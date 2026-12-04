#!/usr/bin/env python3
"""PoC GUARD-05 — `challenger_pk` / `disposer_pk` x-coordinate overlap: prose, wire pipeline and reference disagree on
WHERE the invariant is checked and WHICH refusal code it yields, and no published vector pins it.

Claim
-----
* Prose SL-ORIG-016(3): "`challenger_pk` MUST share zero x-coordinates with `disposer_pk`
  (`CHAIN_SCRIPT_UNSUPPORTED` on overlap in `guardian_slot_pending`)".
* Prose wire pipeline SPEC-01 §7 Step 10 (the only chain-independent `seallink-origin/1` structural step) lists three
  checks — distinct seal outpoints, `disposer_pk`/`arbiter_pk` disjointness, `recovery_seal` script — and never
  mentions `challenger_pk` (the word does not occur in SPEC-01 at all).
* Reference: an origin (or a `seallink-guardian-roster/1`) whose `challenger_pk` shares a key with `disposer_pk` is
  refused at WIRE time with `ORIGIN_UNVERIFIED`; only the `guardian_slot_pending` ScriptPolicy inside a
  `seallink-guardian/1` yields the prose code `CHAIN_SCRIPT_UNSUPPORTED`.
An implementer following the prose therefore either (a) admits such an origin and only fails the later `0x0d`
(`ADMIT_WARD` vs reference `REFUSE`), or (b) refuses it with `CHAIN_SCRIPT_UNSUPPORTED` (code mismatch, forbidden by
SL-WIRE-018 "100% identical refusal codes").  Origin certificates are eternal and immutable, so the divergence is
permanent for every origin issued with e.g. `challenger_pk == disposer_pk`.  None of the published vector files contains
such an origin or roster, so the dual-implementation gate cannot detect the disagreement.

Normative citations (tag v1.0.0-draft.19)
-----------------------------------------
- spec/SPEC-04-origin-and-guardianship.md:94   SL-ORIG-016(3) (quoted above)
- spec/SPEC-04-origin-and-guardianship.md:71   "`challenger_pk != disposer_pk`, pairwise disjoint x-coordinates required
  in `guardian_slot_pending` per `SL-LDGR-004`"
- spec/SPEC-01-wire-and-crypto.md:246-247      Step 10 (no challenger check)
- spec/SPEC-01-wire-and-crypto.md:195          "100% identical refusal codes across Rust, Go, TypeScript, and Python"
- tools/seallink_ref.py:3151-3152              `disp ∩ chal` -> `"ORIGIN_UNVERIFIED"` in `check_guardian_policy_consistency`
- vectors/constraints-and-schemas.json         `negative_guardian_consistency_fixtures` (8 fixtures, none on challenger)

Scenario
--------
Take the suite's base ward origin (`build_refusal_matrix._base_origin_fixture`, same keys as the published fixtures),
set `guardian_policy.challenger_pk = guardian_policy.disposer_pk`, re-sign with the fixture issuer key, and run the
reference wire pipeline and `verify_origin_and_status`.  Then scan the prose and every published vector file.
"""
from __future__ import annotations

import argparse
import copy
import json
import os
import re
import sys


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

import build_refusal_matrix as rm  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

of = rm._base_origin_fixture()
cred_sk = of["_keys"]["reg_cred"]["sk"]
verifier = sv.Tier1Verifier(trusted_origin_issuer_pins=of["trusted_origin_issuer_pins"])


def wire(env: dict, typ: str) -> str:
    ok, res = verifier._verify_object_wire(env, expected_type=typ)
    return "OK" if ok else str(res)


op = copy.deepcopy(of["origin_bundle"]["origin"]["payload"])
gp = op["guardian_policy"]

# (1) control: untouched origin
ctl = wire(sl.sign_envelope(op, [cred_sk]), "seallink-origin/1")
# (2) origin with challenger_pk == disposer_pk
op_bad = copy.deepcopy(op)
op_bad["guardian_policy"]["challenger_pk"] = op_bad["guardian_policy"]["disposer_pk"]
env_bad = sl.sign_envelope(op_bad, [cred_sk])
origin_wire = wire(env_bad, "seallink-origin/1")
bundle_bad = copy.deepcopy(of["origin_bundle"])
bundle_bad["origin"] = env_bad
_, origin_domain = verifier.verify_origin_and_status(bundle_bad, sv.ChainView(copy.deepcopy(of["chain"])))
# (3) roster record with challenger_pk == disposer_pk
vac = gp["roster_seal"]["script_policy"]
roster_p = {
    "arbiter_pk": gp["arbiter_pk"], "challenger_pk": gp["disposer_pk"], "disposer_pk": gp["disposer_pk"],
    "effective_delay_blocks": 144, "genesis": op["genesis"], "issuer": op["issuer"], "network": "main",
    "next_roster_policy": vac, "next_roster_vout": 0, "origin_id": of["_origin_id"], "prev_revision": 1,
    "prev_roster_outpoint": {"txid": gp["roster_seal"]["txid"], "vout": gp["roster_seal"]["vout"]},
    "quorums": gp["quorums"], "revision": 2, "revision_size": 2,
    "slots": [
        {"action": "retain_vacant", "slot": 1, "vacant_outpoint": gp["slots"][0]["vacant_utxo"]},
        {"action": "retain_vacant", "slot": 2, "vacant_outpoint": gp["slots"][1]["vacant_utxo"]},
    ],
    "type": "seallink-guardian-roster/1",
}
roster_wire = wire(sl.sign_envelope(roster_p, [cred_sk]), "seallink-guardian-roster/1")
# (4) the only place where the prose code appears: guardian_slot_pending inside seallink-guardian/1
g_seal = sl.compressed_pubkey(sl.deterministic_privkey("guard-05:g-seal"))
grec_p = {
    "activation_mode": "appointed",
    "active_policy": {"kind": "branch", "template": "either_of_2", "keys": sl.canonical_branch_pair(gp["disposer_pk"], g_seal)},
    "effective_delay_blocks": 144, "genesis": op["genesis"],
    "guardian": {"name": "id/parent-b", "owner_policy": {"kind": "key", "pk": g_seal}, "registration": {"txid": "ab" * 32, "vout": 0}},
    "issuer": op["issuer"], "network": "main", "origin_id": of["_origin_id"],
    "pending_policy": {"kind": "branch", "template": "guardian_slot_pending", "delay_blocks": 144,
                       "keys": {"challenger": gp["disposer_pk"], "disposer": gp["disposer_pk"], "guardian": g_seal}},
    "pending_vout": 1, "prev_outpoint": gp["slots"][1]["vacant_utxo"], "revision": 1, "slot": 2,
    "term": {"mode": "indefinite"}, "type": "seallink-guardian/1",
}
pending_wire = wire(sl.sign_envelope(grec_p, [cred_sk]), "seallink-guardian/1")

print("reference behaviour")
print(f"  control origin (fixture)                                  wire -> {ctl}")
print(f"  origin/1  guardian_policy.challenger_pk == disposer_pk    wire -> {origin_wire}   verify_origin_and_status -> {origin_domain}")
print(f"  guardian-roster/1 challenger_pk == disposer_pk            wire -> {roster_wire}")
print(f"  guardian/1 pending_policy challenger == disposer          wire -> {pending_wire}")

# ---- prose
spec01 = open(os.path.join(ROOT, "spec", "SPEC-01-wire-and-crypto.md")).read().split("\n")
spec04 = open(os.path.join(ROOT, "spec", "SPEC-04-origin-and-guardianship.md")).read().split("\n")
step10 = [i + 1 for i, ln in enumerate(spec01) if "Chain-independent `seallink-origin/1` structural invariants" in ln]
step10_text = " ".join(spec01[step10[0] - 1: step10[0] + 1]) if step10 else ""
spec01_mentions = sum("challenger" in ln for ln in spec01)
rule_lines = [i + 1 for i, ln in enumerate(spec04)
              if "`challenger_pk` MUST share zero x-coordinates with `disposer_pk` (`CHAIN_SCRIPT_UNSUPPORTED` on overlap in `guardian_slot_pending`)" in ln]
print("\nprose")
print(f"  SPEC-04 line(s) {rule_lines}: challenger/disposer overlap -> CHAIN_SCRIPT_UNSUPPORTED 'on overlap in guardian_slot_pending'")
print(f"  SPEC-01 Step 10 at line(s) {step10}: mentions challenger = {'challenger' in step10_text}; "
      f"occurrences of 'challenger' in all of SPEC-01 = {spec01_mentions}")


# ---- vectors: is there ANY published origin / roster whose challenger shares an x-coordinate with its disposer?
def xcoords(spec) -> set[str]:
    if isinstance(spec, str):
        return {spec[2:]}
    if isinstance(spec, dict) and isinstance(spec.get("pks"), list):
        return {k[2:] for k in spec["pks"] if isinstance(k, str)}
    return set()


hits = 0
scanned = 0


def scan(node) -> None:
    global hits, scanned
    if isinstance(node, dict):
        if "challenger_pk" in node and "disposer_pk" in node:
            scanned += 1
            if xcoords(node["challenger_pk"]) & xcoords(node["disposer_pk"]):
                hits += 1
        for v in node.values():
            scan(v)
    elif isinstance(node, list):
        for v in node:
            scan(v)


vdir = os.path.join(ROOT, "vectors")
for fn in sorted(os.listdir(vdir)):
    if fn.endswith(".json"):
        scan(json.load(open(os.path.join(vdir, fn))))
print(f"\nvectors: {scanned} published guardian_policy / roster objects scanned, {hits} with challenger∩disposer overlap")

ok = (
    ctl == "OK" and origin_wire == "ORIGIN_UNVERIFIED" and origin_domain == "ORIGIN_UNVERIFIED"
    and roster_wire == "ORIGIN_UNVERIFIED" and pending_wire == "CHAIN_SCRIPT_UNSUPPORTED"
    and len(rule_lines) == 1 and len(step10) == 1 and spec01_mentions == 0 and hits == 0 and scanned > 0
)
print()
if ok:
    print("CONFIRMED: challenger/disposer overlap is refused by the reference at wire time as ORIGIN_UNVERIFIED on origin/1 and "
          "guardian-roster/1, while prose assigns CHAIN_SCRIPT_UNSUPPORTED 'in guardian_slot_pending', SPEC-01 Step 10 omits the "
          "check, and no published vector covers it")
    sys.exit(0)
print("NOT REPRODUCED: reference/prose/vector facts differ from the claim")
sys.exit(1)
