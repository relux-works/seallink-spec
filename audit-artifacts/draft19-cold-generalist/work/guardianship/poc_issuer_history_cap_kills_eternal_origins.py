#!/usr/bin/env python3
"""PoC GUARD-06 — an "eternal" `seallink-origin/1` (and every status/guardian/roster record under it) becomes
permanently `ORIGIN_UNVERIFIED` the moment its ISSUER's registration receives its 16385th name update — even when all
of those updates were confirmed long AFTER the origin was anchored, and even for purely historical evaluation.

Claim
-----
`max_name_history_entries = 16384` is a consensus parameter.  The reference applies it to the TOTAL length of the
registration lineage (`len(updates) > max_history_steps`) before it looks at the evaluation height, so the check also
fires for `at_height = h_origin` walks whose relevant prefix is two entries long.  Origin certificates are verified
against the issuer's `link.cred` "at `h_origin`" on every single evaluation, and `origin.issuer` /
`capacity_authority` / `end_authority` pin `(name, registration)` for life, so:
  * the issuing authority has a hard LIFETIME budget of 16384 name updates (renewals, key rotations, every manifest
    pin change `m.h`) on the registration it used for origins — it cannot move to a fresh registration without
    abandoning the status spine of every subject it ever certified;
  * update #16385 (a routine renewal is enough) irreversibly bricks every person/agent/organization identity issued
    under that registration: live admission, historical `at_height` evaluation and the `historical_existence_only`
    path used for eternal credentials all refuse — history never shrinks, so there is no recovery;
  * a prose-following implementation that bounds the WALK ("walks the name's confirmed update chain back to
    `issuer.registration` (bounded by ... 16384)") from `h_origin` keeps admitting the same origins -> permanent
    split between conformant implementations on confirmed-chain facts.  No published vector exercises the cap on a
    historical walk (only `bnd-name-history-exact-max-steps-admit`, a live resolution at exactly the cap).
The same whole-lineage check lets a FORMER guardian void his successor's slot by growing his own name (see
poc_exguardian_0x0b_burns_slot.py, trigger B).

Normative citations (tag v1.0.0-draft.19)
-----------------------------------------
- spec/SPEC-04-origin-and-guardianship.md:56   "Eternal validity ...: Verified against `issuer.role_policy` (`link.cred`)
  **at `h_origin`**, surviving routine key rotation and name expiry"
- spec/SPEC-04-origin-and-guardianship.md:25   "Identity permanence: Identity rests on the eternal `origin_id`"
- spec/SPEC-04-origin-and-guardianship.md:43   authorities matched by `(name, registration)` for every later record
- spec/SPEC-03-identity-and-custody.md:44      "walks the name's confirmed update chain back to `issuer.registration`
  (bounded by consensus `profile.max_name_history_entries = 16384` ...)"
- spec/SPEC-02-ledger-and-names.md:38          "`max_name_history_entries` (normative consensus parameter `= 16384` ...)"
- decisions/ADR-035-bounded-stateless-walk-ceilings-without-compaction.md:32  "giving decades of headroom"
- tools/seallink_verifier.py:2964              `if rec.get("history_truncated", False) or len(updates) > self.max_history_steps`
  (executed before the `at_height` target selection at 2985-2995)
- tools/seallink_verifier.py:5155-5168         origin issuer check at `h_origin`; any other error -> `ORIGIN_UNVERIFIED`

Scenario
--------
Published `vectors/trace-02-guardian-succession-assent.json` (origin anchored @749000, tip 750600).  Only ADDED chain
facts: ordinary owner-authored `NAME_UPDATE`s of the issuer `id/civil-registry` in blocks 749400..750599 until its
lineage holds 16384, then 16385 entries.
"""
from __future__ import annotations

import argparse
import copy
import json
import os
import sys
import time


def _repo_root(start: str) -> str:
    cur = os.path.abspath(start)
    while True:
        if os.path.exists(os.path.join(cur, "tools", "seallink_verifier.py")):
            return cur
        nxt = os.path.dirname(cur)
        if nxt == cur:
            raise SystemExit("repo root not found")
        cur = nxt


ap = argparse.ArgumentParser()
ap.add_argument("--repo", default=None)
args = ap.parse_args()
ROOT = args.repo or _repo_root(os.path.dirname(__file__))
sys.path.insert(0, os.path.join(ROOT, "tools"))
sys.dont_write_bytecode = True

import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

t2 = json.load(open(os.path.join(ROOT, "vectors", "trace-02-guardian-succession-assent.json")))
verifier = sv.Tier1Verifier(trusted_origin_issuer_pins=t2["trusted_origin_issuer_pins"])
CAP = verifier.max_history_steps
bundle = {
    "origin": t2["origin"]["object"],
    "origin_anchor_txid": t2["origin_anchor_txid"],
    "name_binding": t2["name_binding"]["object"],
    "name_binding_txid": t2["name_binding_txid"],
    "guardian_records": [t2["stage_0_initial_activation"]["guardian_record"]["object"], t2["stage_1_appointment"]["guardian_record"]["object"]],
    "guardian_assents": [t2["stage_0_initial_activation"]["guardian_assent"]["object"], t2["stage_1_appointment"]["guardian_assent"]["object"]],
    "roster_records": [t2["roster_transition"]["roster_record"]["object"]],
    "initial_guardian_disclosures": {"1": t2["initial_guardian_1_disclosure"]},
    "opened_majority_unix": t2["majority_disclosure"]["majority_obj"]["majority_unix"],
    "majority_salt_hex": t2["majority_disclosure"]["salt_hex"],
}
ISSUER = "id/civil-registry"
h_origin = t2["chain_state"]["txs"][t2["origin_anchor_txid"]]["confirmed_height"]


def grow(cs: dict, name: str, total: int, h_lo: int = 749400, h_hi: int = 750599) -> None:
    """Append ordinary owner-authored same-key NAME_UPDATEs (renewals) until the lineage has `total` entries."""
    rec = cs["names"][name]
    prev = rec["updates"][-1]
    out_hex = prev["output_script_hex"]
    n = total - len(rec["updates"])
    by_h = {v: k for k, v in cs["blocks"].items()}
    for i in range(n):
        h = h_lo + (i * (h_hi - h_lo)) // max(n, 1)
        if h not in by_h:
            by_h[h] = sl.sha256(f"guard-06:block:{h}".encode()).hex()
            cs["blocks"][by_h[h]] = h
        u = {
            "block_hash": by_h[h], "block_time": 1795220000, "confirmed_height": h, "op": "NAME_UPDATE",
            "output_script_hex": out_hex, "owner_policy": prev["owner_policy"],
            "prev_input": {"sighash_bytes": [1], "txid": prev["txid"], "vout": prev["vout"], "witness_policy": prev["owner_policy"]},
            "txid": sl.sha256(f"guard-06:{name}:{i}".encode()).hex(), "vout": 0,
        }
        rec["updates"].append(u)
        prev = u


def verdict(cs: dict, **kw) -> str:
    st, err = verifier.verify_origin_and_status(copy.deepcopy(bundle), sv.ChainView(cs), **kw)
    return err or ("ADMIT_" + st["capacity"].upper())


print(f"consensus cap (LedgerBindingProfile.max_name_history_entries) = {CAP};  origin anchored at h_origin = {h_origin}, tip = {t2['chain_state']['tip_height']}")
print(f"issuer {ISSUER}: published lineage has {len(t2['chain_state']['names'][ISSUER]['updates'])} entries; all added updates are confirmed at >= 749400 (> h_origin)\n")

cs_at = copy.deepcopy(t2["chain_state"])
grow(cs_at, ISSUER, CAP)
t0 = time.time()
at_cap_live = verdict(cs_at)
print(f"issuer lineage = {CAP:5d} entries : live tip -> {at_cap_live}   [{time.time() - t0:.0f} s]")

cs_over = copy.deepcopy(cs_at)
grow(cs_over, ISSUER, CAP + 1, h_lo=750599, h_hi=750600)
over_live = verdict(cs_over)
over_hist = verdict(cs_over, at_height=749350, at_time=1795220000)
over_exist = verdict(cs_over, at_height=749350, historical_existence_only=True)
print(f"issuer lineage = {CAP + 1:5d} entries : live tip -> {over_live}")
print(f"                               historical at_height=749350 (16383 of the updates did not exist yet) -> {over_hist}")
print(f"                               historical_existence_only (eternal-credential subject path)        -> {over_exist}")

ok = (
    CAP == 16384 and at_cap_live == "ADMIT_WARD"
    and over_live == "ORIGIN_UNVERIFIED" and over_hist == "ORIGIN_UNVERIFIED" and over_exist == "ORIGIN_UNVERIFIED"
)
print()
if ok:
    print("CONFIRMED: the issuer's 16385th name update (confirmed long after h_origin) turns its 'eternal' origin certificate "
          "ORIGIN_UNVERIFIED at tip, at historical heights and on the historical_existence_only path — irreversibly")
    sys.exit(0)
print("NOT REPRODUCED: verdicts differ from the claim")
sys.exit(1)
