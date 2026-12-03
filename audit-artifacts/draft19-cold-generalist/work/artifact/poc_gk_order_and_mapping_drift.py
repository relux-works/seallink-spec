#!/usr/bin/env python3
"""
ARTF-11 PoC - verify_artifact_ticket: the reference's validation order and inner-refusal mapping differ from the
normative contract (RUNNERS.md §3.3 "fixed order", profile §2 items 1 and 5); no published vector pins either.

Claim
-----
(a) Order.  vectors/RUNNERS.md:116 ("every domain entrypoint MUST evaluate stages in this fixed order (returning the first
    refusal)") and :126 (verify_artifact_ticket: module gate -> journal.check_continuity() -> check_chain_observation() ->
    closed GatekeeperPolicy + bootstrap_expires_at + duplicate trusted_notaries -> Wire (seallink-ticket/1) ->
    target_sha256 == artifact_target_id -> ...); profiles/PROFILE-artifact-v1.md:29 (journal FIRST, then chain observation,
    "before reading ticket proofs").
    Reference (tools/seallink_verifier.py:10362-10395): ticket wire -> GatekeeperPolicy schema -> CHAIN_MISMATCH ->
    journal -> chain observation -> target_sha256 -> bootstrap_expires_at -> duplicate trusted_notaries.
(b) Mapping.  profiles/PROFILE-artifact-v1.md:42-44 lists the codes that propagate verbatim (LOG_COMPROMISED,
    CRED_ISSUER_CLOSED, JOURNAL_*, CHAIN_MISMATCH + chain-observation errors) and maps "all other proof/structure/
    chain-frame failures to TICKET_PROOF_INVALID".  Reference `_PROPAGATE_HARD_ERRS` (tools/seallink_verifier.py:10426-10439)
    additionally propagates CHAIN_DEPTH_INSUFFICIENT and CHAIN_TX_CONSTRUCTION, and spells two members "CHAIN_VOID" /
    "CHAIN_DISAGREEMENT" - names that do not exist in registry/refusal-codes.json (CHAIN_OBSERVATION_VOID /
    CHAIN_NODE_DISAGREEMENT are the registered codes).

Scenario: published ADMIT vectors with two simultaneous faults (order), and with an under-confirmed / Profile-W-violating
0x09 release anchor (mapping); the expected column is what RUNNERS.md / the profile prescribe.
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
base = cases["d11-artf-hardened-2of3-fsverity-and-release-floor-admit"]


def stale(cc):
    ch = cc["inputs"]["chain"]
    ch["now"] = ch["tip_header_time"] + 99999


def bad_wire(cc):
    cc["inputs"]["ticket"]["unknown_member"] = 1


def bad_policy(cc):
    cc["inputs"]["policy"]["bootstrap_expires_at"] = 1        # forbidden in hardened mode -> WIRE_MEMBER


def bad_target(cc):
    cc["inputs"]["ticket"]["target_sha256"] = "00" * 32


def dup_notary(cc):
    tn = cc["inputs"]["policy"]["trusted_notaries"]
    tn.append(copy.deepcopy(tn[0]))


def lost_journal(cc):
    cc["inputs"]["journal"] = {"journal_id": "ab" * 32, "pos": 5, "witness_pos": 2}


def run(*muts, case=base, **inp):
    cc = copy.deepcopy(case)
    for m in muts:
        m(cc)
    cc["inputs"].update(inp)
    return bss.execute_security_case(cc)


singles = {"stale": stale, "bad_wire": bad_wire, "bad_policy": bad_policy, "bad_target": bad_target, "dup_notary": dup_notary,
           "lost_journal": lost_journal}
single_res = {k: run(f) for k, f in singles.items()}
print("single faults:", single_res)

order = [
    ("lost_journal + bad_wire", (lost_journal, bad_wire), "JOURNAL_LOST"),
    ("lost_journal + bad_policy", (lost_journal, bad_policy), "JOURNAL_LOST"),
    ("stale + bad_wire", (stale, bad_wire), "CHAIN_TIP_STALE"),
    ("stale + bad_policy", (stale, bad_policy), "CHAIN_TIP_STALE"),
    ("dup_notary + bad_wire", (dup_notary, bad_wire), "ARTIFACT_POLICY_DENIED"),
    ("dup_notary + bad_target", (dup_notary, bad_target), "ARTIFACT_POLICY_DENIED"),
]
diverge = 0
print("(a) two simultaneous faults - RUNNERS.md:126 fixed order vs reference:")
for label, muts, want in order:
    got = run(*muts)
    diverge += 1 if got != ("REFUSE", want) else 0
    print(f"    {label:28s} RUNNERS first refusal = {want:24s} reference = {got}")

rel_only = cases["d11-artf-release-only-ticket-bootstrap-valid-admit"]
ch = rel_only["inputs"]["chain"]
anchor = rel_only["inputs"]["ticket"]["release_anchor_txid"]
depth = ch["tip_height"] - ch["txs"][anchor]["confirmed_height"] + 1
got_depth = run(case=rel_only, operator_min_depth=depth + 1)


def break_w(cc):
    cc["inputs"]["chain"]["txs"][anchor]["inputs"][0]["script_sig_hex"] = "51"


got_w = run(break_w, case=rel_only)
print("(b) inner-refusal mapping - profile §2 item 5 says TICKET_PROOF_INVALID for both:")
print(f"    eternal release anchor at depth {depth} with operator_min_depth={depth + 1} -> reference {got_depth}")
print(f"    eternal release anchor violating Witness Profile W           -> reference {got_w}")

with open(os.path.join(REPO, "registry", "refusal-codes.json")) as fh:
    registered = {c["code"] for c in json.load(fh)["codes"]}
src = inspect.getsource(sv.Tier1Verifier.verify_artifact_ticket)
block = src[src.index("_PROPAGATE_HARD_ERRS = frozenset({"):]
block = block[:block.index("})")]
members = [m.strip().strip('",') for m in block.split("\n")[1:] if m.strip()]
unregistered = [m for m in members if m not in registered]
prose_list = "\n".join(read_lines("profiles/PROFILE-artifact-v1.md")[41:44])
extra = [m for m in members if m in registered and f"`{m}`" not in prose_list]
print(f"(c) _PROPAGATE_HARD_ERRS = {members}")
print(f"    not in registry/refusal-codes.json: {unregistered}; propagated but absent from profile:42 list: {extra}")

ok = (
    single_res["lost_journal"] == ("REFUSE", "JOURNAL_LOST") and single_res["stale"] == ("REFUSE", "CHAIN_TIP_STALE")
    and diverge == len(order)
    and got_depth == ("REFUSE", "CHAIN_DEPTH_INSUFFICIENT") and got_w == ("REFUSE", "CHAIN_TX_CONSTRUCTION")
    and unregistered == ["CHAIN_VOID", "CHAIN_DISAGREEMENT"] and sorted(extra) == ["CHAIN_DEPTH_INSUFFICIENT", "CHAIN_TX_CONSTRUCTION"]
)
finish(ok, f"reference verify_artifact_ticket returns a different first refusal than the RUNNERS.md §3.3 fixed order on "
           f"{diverge}/{len(order)} two-fault inputs, propagates CHAIN_DEPTH_INSUFFICIENT / CHAIN_TX_CONSTRUCTION that profile §2 "
           "item 5 maps to TICKET_PROOF_INVALID, and its propagate-set names two unregistered codes")
