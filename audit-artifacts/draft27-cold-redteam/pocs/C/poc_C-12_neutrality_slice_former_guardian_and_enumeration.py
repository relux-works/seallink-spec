#!/usr/bin/env python3
"""C-12 — Neutrality slice fails closed on ANY historical guardian and is specified as an
exponential enumeration.

(b) CLASS I (MEDIUM): published fixture d13-m10-termination-by-contract-arbiter-admit (ward party
    id/child-leo; at h_formation = 750000 slot 1 of former guardian id/parent-a is already
    contested_burned, so parent-a is a FORMER guardian).  If parent-a merely performs a routine
    planned cold owner rotation (tx1 P1->P2 + tx2) or sells its name at any time before
    h_formation, `resolve_name(pin, at_height=h_formation)` against the pinned owner_policy fails
    and the neutral arbiter's termination is refused -> no arbiter/moderated contract formed after
    that point can ever be verified for this ward (nor, per SPEC-05:76, for the emancipated adult).
    Control: unchanged history -> ADMIT; the same rotation AFTER h_formation -> ADMIT.
(a) CLASS II (LOW, inspection + timing): SPEC-05:76 tests a dormant {"p":H} against "all
    1..len(pks) thresholds & non-empty subsets of cand_pol.pks" (sum_k C(32,k)*k = 32*2^31 ~ 6.9e10
    SHA-256(JCS) evaluations for a 32-key arbiter policy) — the reference instead requires the
    manifest disclosure and answers in milliseconds (published d26m-s12b fixture re-drafted with a
    32-key arbiter policy and an unrelated undisclosed dormant pin).
"""
from __future__ import annotations

import copy
import itertools
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _util import GEN, H, finalize, h32, kp, rm, run, sl, sv  # noqa: E402

R = H.Result("C-12")
# ---------------------------------------------------------------------------------- (b)
c = H.case("d13-m10-termination-by-contract-arbiter-admit")
gpin = c["inputs"]["origin_bundle"]["guardian_records"][1]["payload"]["guardian"]
us = c["inputs"]["chain"]["names"]["id/parent-a"]["updates"]
val = json.loads(sl.parse_name_output_raw(bytes.fromhex(us[-1]["output_script_hex"]))["value_bytes"])
v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=GEN, enforce_schemas=True, require_jsonschema=True,
                     trusted_origin_issuer_pins=c["inputs"]["trusted_origin_issuer_pins"])
ch_v = sv.ChainView(c["inputs"]["chain"])
h_f = v._resolve_contract_formation_height(c["inputs"]["contract"], ch_v)
st, _ = v.verify_origin_and_status(c["inputs"]["origin_bundle"], ch_v, journal=None, at_height=h_f, collect_historical_guardians=True)
R.check("fixture: parent-a is a FORMER guardian at h_formation (slot 1 contested_burned)", (st["slots"][1]["state"], [g["name"] for g in st["historical_guardians"]]), ("contested_burned", ["id/parent-a"]))


def with_parent_a(extra):
    cc = copy.deepcopy(c)
    cc["inputs"]["chain"]["names"]["id/parent-a"] = sv.make_name_history(
        "id/parent-a", gpin["registration"], gpin["owner_policy"], val, first_height=us[0]["confirmed_height"],
        update_height=us[1]["confirmed_height"], update_txid=us[1]["txid"], extra_updates=extra)
    finalize(cc["inputs"])
    return H.run(cc)


p2 = {"kind": "key", "pk": kp("c12-parent-a-cold2")["comp"]}
R.check("(b) CONTROL: unchanged former-guardian history -> arbiter termination ADMIT", with_parent_a([]), ("ADMIT", None))
R.check("(b) EXPLOIT: former guardian's routine cold rotation (tx1+tx2) before h_formation -> REFUSE",
        with_parent_a([{"value": {}, "owner_policy": p2, "txid": h32("c12-rot1"), "confirmed_height": 749400},
                       {"value": val, "owner_policy": p2, "txid": h32("c12-rot2"), "confirmed_height": 749410}]), ("REFUSE", "NAME_OWNER_MISMATCH"))
R.check("(b) EXPLOIT: former guardian sells its name before h_formation -> REFUSE",
        with_parent_a([{"value": {}, "owner_policy": {"kind": "key", "pk": kp("c12-buyer")["comp"]}, "txid": h32("c12-sell"), "confirmed_height": 749400}]),
        ("REFUSE", "NAME_WRITER_UNVERIFIED"))
R.check("(b) CONTROL: the same rotation AFTER h_formation -> ADMIT",
        with_parent_a([{"value": {}, "owner_policy": p2, "txid": h32("c12-rot1b"), "confirmed_height": 750050},
                       {"value": val, "owner_policy": p2, "txid": h32("c12-rot2b"), "confirmed_height": 750060}]), ("ADMIT", None))

# ---------------------------------------------------------------------------------- (a)
fx = rm._contract_fx()
ks = [kp(f"c12-32k-{i}") for i in range(32)]
pks = sorted(k["xonly"] for k in ks)
p_own = {"kind": "key", "pk": kp("c12-p-own")["comp"]}
p_reg = {"txid": h32("c12-p-reg"), "vout": 0}
ch32 = copy.deepcopy(fx["chain"])
ch32["names"]["id/c12-dormant-p"] = sv.make_name_history("id/c12-dormant-p", p_reg, p_own, {"link": {"grant": {"p": h32("c12-unrelated-policy")}}},
                                                         first_height=748000, update_height=749000, firstupdate_self_funded=True)
c32 = copy.deepcopy(fx["bundle"]["contract"])
c32.pop("seal", None)
c32["window"] = {"not_before_height": 749500}
c32["parties"][0] = {**copy.deepcopy(fx["bundle"]["contract"]["parties"][0]), "name_pin": {"name": "id/c12-dormant-p", "owner_policy": p_own, "registration": p_reg}}
c32["arbiter_signing_policy"] = {"m": 1, "pks": pks}
tp = {"contract_id": sl.object_id(c32), "genesis": GEN, "issued_at": 1795219999, "network": "main", "reason": "dispute", "termination_branch": "arbiter", "type": "seallink-termination/1"}
signer = next(k for k in ks if k["xonly"] == pks[0])
t32 = {"payload": tp, "signatures": {"policy": {"m": 1, "pks": pks}, "sigs": [{"pk": pks[0], "sig": sl.schnorr_sign(sl.signing_digest(tp), signer["sk"])}]}}
t0 = time.perf_counter()
r32 = run("termination", finalize({"chain": ch32, "contract": c32, "termination": t32}))
dt_ref = time.perf_counter() - t0
R.check("(a) reference: 32-key arbiter vs undisclosed dormant pin refused without enumeration", r32, ("REFUSE", "WIRE_SIGNATURE"))
R.check("(a) reference completes in < 5 s", dt_ref < 5.0, True)
n_literal = sum(len(list(itertools.combinations(range(4), k))) * k for k in range(1, 5))  # sanity of the formula on n = 4
assert n_literal == 4 * 2 ** 3
N_EVAL = 32 * 2 ** 31
t1 = time.perf_counter()
cnt = 0
for sub in itertools.islice(itertools.combinations(pks, 16), 2000):
    for m in (1, 8):
        sl.sha256(sl.jcs_encode({"m": m, "pks": list(sub)}))
        cnt += 1
per = (time.perf_counter() - t1) / cnt
R.check("(a) CLASS II: spec-literal enumeration needs > 1e10 hash evaluations (> 1 hour at measured rate)", (N_EVAL > 10**10, N_EVAL * per > 3600), (True, True))
R.note(f"(a) reference {dt_ref * 1000:.0f} ms; literal model {N_EVAL:.2e} evals x {per * 1e6:.1f} us = {N_EVAL * per / 3600:.0f} h per check")
R.note("spec: SPEC-05:76 (historical guardians fail closed at h_formation; dormant enumeration over all subsets), SPEC-03:43 (bounded enumeration elsewhere)")
R.note("code: tools/seallink_verifier.py:17687-17723 (_check_name_pin_actor: exact owner_policy pin at h_formation, fail closed; dormant needs manifest disclosure), 17731-17770 (ALL historical guardians)")
R.finish("CLASS I MEDIUM CONFIRMED")
