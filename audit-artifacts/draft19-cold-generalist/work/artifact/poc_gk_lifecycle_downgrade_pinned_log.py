#!/usr/bin/env python3
"""
ARTF-09 PoC - pinning a `log_id` in GatekeeperPolicy does not constrain the lifecycle: an `eternal` 0x09 release from a
log-pinned release issuer, and a `revocable`/`eternal` 0x04 act from a log-pinned notary (standard mode), are admitted
without the pinned log ever being consulted, and the closed policy schema has no way to demand `log_tracked`.

Claim
-----
  profiles/PROFILE-artifact-v1.md:31   ("release issuers without a pinned log_id in policy authorize eternal 0x09 releases
                                        only, while log_tracked releases require a matching pinned log_id") - nothing limits
                                        an issuer WITH a pinned log_id to log_tracked releases
  tools/seallink_verifier.py:10496-10502 (tr_cands: the `log_id` pin is only required for log_tracked releases)
  tools/seallink_verifier.py:10531     (`expected_log_id=... if rel_p["lifecycle"] == "log_tracked" else None`)
  profiles/PROFILE-artifact-v1.md:33,37-38 (a pinned-log notary's 0x04 act needs an absent_notary_proof only in hardened mode)
  tools/seallink_verifier.py:10676-10693 (non-log_tracked act: verify_notary_act only; no pinned-log lookup)
  tools/seallink_verifier.py:10729     (missing absent proof is an error only when mode == "hardened")
  schemas/profile-artifact.schema.json:291-368 (GatekeeperPolicy: no lifecycle / require-log member)
  spec/SPEC-05-contracts-and-credentials.md:158 (shadow-log defence: verifiers "MUST pin expected_log_id")
Consequence: the pinned transparency log, its `rel:` / `act:` / `target:` kill-switches and the separate `log_seal` custody
(profiles/PROFILE-artifact-v1.md:149) add nothing against a holder of `link.release` / `link.notary` alone - it can mint a
0x09 / 0x04-anchored item that bypasses the log entirely; such an item can only be killed by a 0x0b break.

Scenario (published vectors, minimally mutated):
  R) d11-artf-hardened-2of3-fsverity-and-release-floor-admit (hardened, eternal release): add a `log_id` pin to the
     trusted release issuer -> still ADMIT; the ticket carries no release-log material at all.
  N) d11-mut-ticket-revocable-notary-0x05-policy-denied with the notary seal left unspent (a live revocable 0x04 act),
     standard mode: baseline ADMIT; add a `log_id` pin to that notary -> still ADMIT with zero log material (the same
     policy in hardened mode correctly demands an absent_notary_proof).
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
PIN = "cd" * 32

# R) release issuer with a pinned release log presents an eternal (0x09) release - hardened mode
c = cases["d11-artf-hardened-2of3-fsverity-and-release-floor-admit"]
rel = c["inputs"]["ticket"]["release"]["payload"]
r_base = bss.execute_security_case(c)
cr = copy.deepcopy(c)
cr["inputs"]["policy"]["trusted_release_issuers"][0]["log_id"] = PIN
r_pin = bss.execute_security_case(cr)
rel_log_keys = sorted(k for k in c["inputs"]["ticket"] if k.startswith("release_") and k != "release_anchor_txid")
print(f"R) mode={c['inputs']['policy']['mode']} release lifecycle={rel['lifecycle']} product={rel['product_id']} "
      f"release-log fields in ticket={rel_log_keys}")
print(f"   baseline (issuer has no log pin)              -> {r_base}")
print(f"   trusted_release_issuers[0].log_id = {PIN[:8]}.. -> {r_pin}   (pinned release log never consulted)")

# N) notary with a pinned notary log presents a revocable (0x04) act - standard mode
c2 = cases["d11-mut-ticket-revocable-notary-0x05-policy-denied"]
cn = copy.deepcopy(c2)
act = cn["inputs"]["ticket"]["notarizations"][0]["notary_act"]["payload"]
seal = act["notary_seal"]
out = cn["inputs"]["chain"]["txs"][seal["txid"]]["outputs"][str(seal["vout"])]
spender = out.pop("spent_by_txid")
cn["inputs"]["chain"]["txs"].pop(spender)                       # undo the 0x05 withdrawal: the 0x04 act is live
n_base = bss.execute_security_case(cn)
cn_pin = copy.deepcopy(cn)
cn_pin["inputs"]["policy"]["trusted_notaries"][0]["log_id"] = PIN
n_pin = bss.execute_security_case(cn_pin)
cn_hard = copy.deepcopy(cn_pin)
cn_hard["inputs"]["policy"]["mode"] = "hardened"
n_hard = bss.execute_security_case(cn_hard)
ent_keys = sorted(cn["inputs"]["ticket"]["notarizations"][0].keys())
print(f"N) mode={cn['inputs']['policy']['mode']} act lifecycle={act['lifecycle']} ticket entry keys={ent_keys} "
      f"absent_notary_proofs={len(cn['inputs']['ticket'].get('absent_notary_proofs', []))}")
print(f"   baseline (notary has no log pin)          -> {n_base}")
print(f"   trusted_notaries[0].log_id = {PIN[:8]}..    -> {n_pin}   (pinned notary log / target: veto never consulted)")
print(f"   same policy in hardened mode              -> {n_hard}   (absent_notary_proof demanded)")

with open(os.path.join(REPO, "schemas", "profile-artifact.schema.json")) as fh:
    gp = json.load(fh)["$defs"]["GatekeeperPolicy"]
tn_keys = sorted(gp["properties"]["trusted_notaries"]["items"]["properties"])
tr_keys = sorted(gp["properties"]["trusted_release_issuers"]["items"]["properties"])
top_keys = sorted(gp["properties"])
print(f"GatekeeperPolicy keys: {top_keys}")
print(f"  trusted_notaries[] keys: {tn_keys}; trusted_release_issuers[] keys: {tr_keys}")
no_knob = not any("lifecycle" in k or "require_log" in k for k in top_keys + tn_keys + tr_keys)

ok = (
    r_base == ("ADMIT", None) and r_pin == ("ADMIT", None) and rel["lifecycle"] == "eternal" and rel_log_keys == []
    and n_base == ("ADMIT", None) and n_pin == ("ADMIT", None) and n_hard == ("REFUSE", "TICKET_PROOF_INVALID") and no_knob
)
finish(ok, "with a log_id pinned for the release issuer (hardened) and for the notary (standard), an eternal 0x09 release and "
           "a revocable 0x04 act are still ADMITted with no log material; GatekeeperPolicy cannot require log_tracked")
