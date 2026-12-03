#!/usr/bin/env python3
"""
ARTF-15 PoC - GatekeeperPolicy identity pins ignore `owner_policy` (a REQUIRED NamePin member): an on-chain transfer of a
trusted notary's name hands Gatekeeper notarizing authority to the new owner, contradicting SPEC-05 §5.

Claim
-----
  spec/SPEC-05-contracts-and-credentials.md:139 ("Every reference to a notary pins (name, registration, owner_policy) with
                                        mandatory writer verification (SL-LDGR-007) so transferring a notary's name never
                                        transfers notarizing authority.")
  schemas/profile-artifact.schema.json:306-309,331-334 (notary_pin / issuer_pin are NamePin - owner_policy required by
                                        schemas/common.schema.json:500 - "matched by (name, registration) to survive cold
                                        owner_policy rotations")
  profiles/PROFILE-artifact-v1.md:31   (issuer NamePin "matching (name, registration), surviving cold owner_policy rotation")
  tools/seallink_verifier.py:212-214   (_same_actor_reg compares name + registration only)
  tools/seallink_verifier.py:10562     (trusted-notary match), :10497-10498 (trusted release issuer match)
The pinned owner_policy is never evaluated - not even as the start of a custody chain - so a SIGHASH_ALL transfer of the
name (a sale, or a hand-over the policy author never approved) is indistinguishable from a cold rotation.  Together with
ARTF-09 (a pinned log does not constrain the lifecycle) the new owner needs nothing but the name: it publishes its own
link.notary key and mints 0x04-anchored acts.

Scenario (main-network ChainView fixture built with the repo's own helpers):
  id/audit-notary: FIRSTUPDATE + update by P1 (link.notary = K1) -> SIGHASH_ALL transfer P1 -> P2 -> P2 self-update
  (link.notary = K2).  P2 signs an eternal artifact-notarization (K2) for an arbitrary artifact and anchors it with 0x04.
  GatekeeperPolicy (standard, quorum 1) pins notary_pin = (name, registration, owner_policy = P1) AND a log_id.
  -> ADMIT, verified_notaries = [the pinned notary].  Control: published ADMIT vectors still ADMIT after every policy pin's
  owner_policy is replaced by an unrelated key.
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
import build_refusal_matrix as rm  # noqa: E402
import build_security_suite as bss  # noqa: E402
import build_d19_mut_c4 as c4  # noqa: E402


def kp(label):
    sk = sl.deterministic_privkey("audit-d19-artifact:" + label)
    return {"sk": sk, "comp": sl.compressed_pubkey(sk), "xonly": sl.xonly_pubkey(sk)}


def h32(label):
    return sl.sha256(("audit-d19-artifact-hex:" + label).encode()).hex()


P1, P2, K1, K2 = kp("n-own1"), kp("n-own2"), kp("n-role1"), kp("n-role2")
POL1, POL2 = {"kind": "key", "pk": P1["comp"]}, {"kind": "key", "pk": P2["comp"]}
name, reg = "id/audit-notary", {"txid": h32("n-reg"), "vout": 0}
chain = copy.deepcopy(rm._base_invocation_fixture()["chain"])
hist = sv.make_name_history(
    name, reg, POL1, {"link": {"notary": K1["xonly"]}}, first_height=748000, update_height=749000,
    extra_updates=[
        {"txid": h32("n-xfer"), "confirmed_height": 749100, "owner_policy": POL2, "value": {}},                 # P1 -> P2, SIGHASH_ALL by P1
        {"txid": h32("n-p2-upd"), "confirmed_height": 749200, "owner_policy": POL2, "witness_policy": POL2,
         "value": {"link": {"notary": K2["xonly"]}}},                                                           # P2 installs its own role key
    ],
)
for u in hist["updates"]:
    u["block_hash"] = h32("blk-%d" % u["confirmed_height"])
    chain["blocks"][u["block_hash"]] = u["confirmed_height"]
chain["names"][name] = hist
art = {"digest": h32("arbitrary-artifact"), "scheme": "sha256"}
tid = sl.artifact_target_id(art)
act = sl.sign_envelope({
    "act_kind": "artifact-notarization", "attested_at": chain["now"] - 100,
    "details": {"artifact_identity": art, "claims": [{"claim_id": "seallink.org/build-repro", "verdict": "pass"}], "kind": "artifact-notarization"},
    "genesis": GENESIS_MAIN, "lifecycle": "eternal", "network": "main",
    "notary": {"name": name, "owner_policy": POL2, "registration": reg, "role_policy": {"m": 1, "pks": [K2["xonly"]]}},
    "target_sha256": tid, "tip_hash": chain["tip_hash"], "tip_height": chain["tip_height"], "type": "seallink-notary/1",
}, [K2["sk"]])
anchor = h32("n-anchor")
c4._add_pw_tx(chain, anchor, height=749500, opreturn_hex=sl.encode_opreturn(0x04, sl.content_addr(act)).hex(), tag="audit-n-anchor")
ticket = {"type": "seallink-ticket/1", "network": "main", "genesis": GENESIS_MAIN, "artifact_identity": art, "target_sha256": tid,
          "notarizations": [{"notary_act": act, "anchor_txid": anchor}]}
policy = {"mode": "standard", "quorum_m": 1, "required_claims": ["seallink.org/build-repro"], "allow_reinstatement": True,
          "require_release": False,
          "trusted_notaries": [{"notary_pin": {"name": name, "registration": reg, "owner_policy": POL1}, "log_id": "cd" * 32}]}
v = sv.Tier1Verifier(enabled_modules=["core", "artifact-notarization"])
res = v.verify_artifact_ticket(ticket, policy, sv.ChainView(chain))
print("name history of the pinned notary:")
for u in hist["updates"]:
    print(f"    h={u['confirmed_height']} {u['op']:16s} owner={u['owner_policy']['pk'][:16]}.. "
          f"signed_by={(u.get('prev_input') or {}).get('witness_policy', {}).get('pk', '-')[:16]}")
print(f"policy pin: owner_policy={POL1['pk'][:16]}.. (P1), log_id pinned; act signed by link.notary of the NEW owner P2, lifecycle=eternal")
print(f"verify_artifact_ticket -> {res.verdict} {res.refusal_code} details={res.details}")

cases = load_cases()
other = {"kind": "key", "pk": sl.compressed_pubkey(sl.deterministic_privkey("audit-d19-artifact:unrelated"))}
ctl = []
for cid in ("d11-artf-hardened-2of3-fsverity-and-release-floor-admit", "d11-artf-verdict-inconclusive-abstains-quorum1-admit"):
    cc = copy.deepcopy(cases[cid])
    for tn in cc["inputs"]["policy"]["trusted_notaries"]:
        tn["notary_pin"]["owner_policy"] = other
    for tr in cc["inputs"]["policy"].get("trusted_release_issuers", []):
        tr["issuer_pin"]["owner_policy"] = other
    got = bss.execute_security_case(cc)
    ctl.append(got)
    print(f"control {cid}: every policy pin's owner_policy replaced by an unrelated key -> {got}")
line139 = read_lines("spec/SPEC-05-contracts-and-credentials.md")[138]
claim = "transferring a notary's name never transfers notarizing authority" in line139

ok = (res.verdict, res.refusal_code) == ("ADMIT", None) and all(c == ("ADMIT", None) for c in ctl) and claim
finish(ok, "after an on-chain transfer of the pinned notary name, the NEW owner's 0x04 eternal act is ADMITted under a policy "
           "pinning the OLD owner_policy and a log_id; pin owner_policy is never evaluated, contradicting SPEC-05:139")
