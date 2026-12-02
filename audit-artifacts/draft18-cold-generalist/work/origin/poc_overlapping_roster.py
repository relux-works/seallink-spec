#!/usr/bin/env python3
"""PoC: overlapping 0x0f roster transitions have no normative ordering rule (split-brain).

SPEC-04 §3.5(4) defines, per transition, `roster_eff_h = h_roster + effective_delay_blocks`
and says Revision R's slots are traced "strictly up to roster_eff_h" and spends after it
"strictly inside Revision R + 1".  Nothing forbids (or orders) a second 0x0f (R+1 -> R+2)
that spends R+1's `next_roster_vout` *before* R+1 has taken effect.  When R+2 has a
shorter delay, its own formula makes it effective before R+1.

The reference verifier silently applies an undocumented rule: R+2 cannot take effect
until R+1 does (the walk `break`s at the first not-yet-effective transition), i.e.
effective height = max(eff(R+1), eff(R+2)).  A clean-room verifier applying the prose
formula literally treats R+2 as effective at h2 + d2.  Both cannot be conformant; ward
admission (`guardian_context.revision` must equal the "latest effective roster revision",
SPEC-04 §3.3 step 3) and slot-state tracing diverge for the whole overlap window.

Run from repo root:  python3 audit-artifacts/draft18-cold-generalist/work/origin/poc_overlapping_roster.py
"""
from __future__ import annotations

import copy
import glob
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, "tools")
import build_refusal_matrix as rm  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

ROOT = Path(".")
spec04 = (ROOT / "spec/SPEC-04-origin-and-guardianship.md").read_text(encoding="utf-8")

# ---- 1. Normative text: per-transition effective height, no ordering rule for overlap ----
eff_line = [ln for ln in spec04.splitlines() if "roster_eff_h = h_roster + effective_delay_blocks" in ln]
assert eff_line, "formula not found"
print("[spec] SPEC-04 §3.5(4):", re.search(r"The new roster takes effect[^.]*\.", eff_line[0]).group(0)[:200])
overlap_terms = ["not yet effective", "not-yet-effective", "before the previous roster", "pending roster",
                 "overlapping roster", "prior roster takes effect", "max(roster_eff_h", "previous transition takes effect"]
hits = [t for t in overlap_terms if t in spec04]
print("[spec] any rule for a 0x0f spending a not-yet-effective roster seal?", hits or "NONE")

# ---- 2. No vector exercises >= 2 valid roster transitions ----
def _count_multi(o):
    n = 0
    if isinstance(o, dict):
        rr = o.get("roster_records")
        if isinstance(rr, list) and len(rr) >= 2 and all(isinstance(x, dict) for x in rr):
            n += 1
        for v in o.values():
            n += _count_multi(v)
    elif isinstance(o, list):
        for v in o:
            n += _count_multi(v)
    return n

multi = {f: _count_multi(json.loads(Path(f).read_text())) for f in sorted(glob.glob("vectors/*.json"))}
print("[vectors] cases with >=2 well-formed roster_records:", sum(multi.values()))

# ---- 3. Drive the reference verifier ----
of = rm._base_origin_fixture()
op = of["origin_bundle"]["origin"]["payload"]
gp = op["guardian_policy"]
k = of["_keys"]
disp, arb = k["disp"], k["arb"]
vac_pol = {"kind": "branch", "template": "both_of_2", "keys": sl.canonical_branch_pair(disp["comp"], arb["comp"])}
g1_id = sl.object_id(of["origin_bundle"]["guardian_records"][0]["payload"])


def roster(prev_rev: int, rev: int, prev_op: dict, delay: int) -> dict:
    return {
        "arbiter_pk": arb["comp"], "challenger_pk": gp["challenger_pk"], "disposer_pk": disp["comp"],
        "effective_delay_blocks": delay, "genesis": rm.GENESIS_MAIN, "issuer": op["issuer"], "network": "main",
        "next_roster_policy": vac_pol, "next_roster_vout": 0, "origin_id": of["_origin_id"],
        "prev_revision": prev_rev, "prev_roster_outpoint": prev_op, "quorums": gp["quorums"],
        "revision": rev, "revision_size": 2,
        "slots": [
            {"action": "retain_active", "active_outpoint": {"txid": rm._h32("og1-init-0x12"), "vout": 0}, "guardian_id": g1_id, "slot": 1},
            {"action": "retain_vacant", "vacant_outpoint": {"txid": rm._h32("os2-vac"), "vout": 0}, "slot": 2},
        ],
        "type": "seallink-guardian-roster/1",
    }


H2, D2 = 749100, 900   # R1 -> R2 : effective 750000
H3, D3 = 749200, 144   # R2 -> R3 : spends R2's next_roster_vout before R2 is effective; own formula -> 749344
r2 = sl.sign_envelope(roster(1, 2, {"txid": rm._h32("oroster-tx"), "vout": 0}, D2), [k["reg_cred"]["sk"]])
r2tx = rm._h32("poc-r2-tx")
r3 = sl.sign_envelope(roster(2, 3, {"txid": r2tx, "vout": 0}, D3), [k["reg_cred"]["sk"]])
r3tx = rm._h32("poc-r3-tx")
ch = of["chain"]
ch["txs"][rm._h32("oroster-tx")]["outputs"]["0"]["spent_by_txid"] = r2tx
ch["txs"][r2tx] = {"confirmed_height": H2, "inputs": [rm.make_policy_input(rm._h32("oroster-tx"), 0, vac_pol)],
                   "opreturn_hex": sl.encode_opreturn(0x0F, sl.content_addr(r2)).hex(),
                   "outputs": {"0": {"script_pubkey_hex": rm._spk_hex(vac_pol), "spent_by_txid": r3tx}}}
ch["txs"][r3tx] = {"confirmed_height": H3, "inputs": [rm.make_policy_input(r2tx, 0, vac_pol)],
                   "opreturn_hex": sl.encode_opreturn(0x0F, sl.content_addr(r3)).hex(),
                   "outputs": {"0": {"script_pubkey_hex": rm._spk_hex(vac_pol)}}}
of["origin_bundle"]["roster_records"] = [r2, r3]
base_inputs = {"chain": ch, "origin_bundle": of["origin_bundle"], "trusted_origin_issuer_pins": of["trusted_origin_issuer_pins"]}


def effective_revision(tip: int) -> tuple[int | None, str | None]:
    inp = copy.deepcopy(base_inputs)
    rm.sync_chain_tip(inp["chain"], height=tip, tip_hash=rm._h32(f"poc-tip-{tip}"))
    rm.normalize_chain_fixture(inp["chain"], wire_context=inp, upgrade_witness_w=True, strip_bare_opreturn=True)
    v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=rm.GENESIS_MAIN, operator_min_depth=1,
                         trusted_origin_issuer_pins=inp["trusted_origin_issuer_pins"], enforce_schemas=True,
                         require_jsonschema=True)
    st, err = v.verify_origin_and_status(inp["origin_bundle"], sv.ChainView(inp["chain"]))
    return (st or {}).get("roster", {}).get("revision"), err


eff2, eff3 = H2 + D2, H3 + D3
print(f"[chain] 0x0f R1->R2 at {H2} delay {D2} => roster_eff_h(R2) = {eff2}")
print(f"[chain] 0x0f R2->R3 at {H3} delay {D3} => roster_eff_h(R3) = {eff3}  (spends R2's roster seal before R2 is effective)")
divergent = []
for tip in (eff3 - 1, eff3, 749600, eff2 - 1, eff2):
    rev, err = effective_revision(tip)
    literal = 3 if tip >= eff3 else 1   # literal per-transition formula: latest transition whose roster_eff_h <= tip
    print(f"  tip={tip}: reference latest-effective revision={rev} err={err} | prose-literal revision={literal}")
    if err is None and rev != literal:
        divergent.append(tip)

if (not hits) and sum(multi.values()) == 0 and divergent:
    print(f"CONFIRMED: overlapping 0x0f transitions are unordered in SPEC-04 §3.5; reference keeps revision 1 for "
          f"heights {divergent[0]}..{divergent[-1]} where R3's own roster_eff_h={eff3} has passed (prose-literal => revision 3); "
          f"no vector covers multi-transition roster chains")
    sys.exit(0)
print("NOT REPRODUCED")
sys.exit(1)
