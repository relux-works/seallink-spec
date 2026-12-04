#!/usr/bin/env python3
"""GUARD-01 PoC: presenting vs. withholding the optional majority opening yields two DIFFERENT
autonomous bindings (ADMIT B_2 vs ADMIT B_3) for one identical confirmed chain.

Scenario (all confirmed, one ChainView, identical origin_bundle except the two optional
`opened_majority_unix` / `majority_salt_hex` members):
  1. ward `person` origin with guardian_policy + claims.majority_commitment (T).
  2. 0x0c #1 (B_1 -> B_2, the adult's fresh key K2) matures at h_promo1 with block_times[h_promo1] >= T
     -> calendar-majority State-4 emancipation (SPEC-04 §5.1 path 2, needs T to be known).
  3. later the capacity authority anchors seallink-capacity/1 (h_cap > h_promo1).
  4. disposer+arbiter run a rogue 0x0c #2 (B_2 -> B_3, thief key K3) at h_rec2 > h_cap.
  5. the adult (owner of B_2, key K2) vetoes it with an owner-authored 0x10(B_3) inside the window.

With the opening, the verifier knows the subject was State-4 BEFORE h_cancel -> the 0x10 is a valid adult veto
-> ADMIT B_2.  Without it, the 0x10 is "locked out by capacity/1" (D20-FIX-04 carve-out) and the verifier
cannot see the T-dependent emancipation -> the veto is ignored -> ADMIT B_3 (thief).

Offline, read-only: drives tools/seallink_verifier.py + tools/build_refusal_matrix.py fixtures of the target tree.
"""
import argparse
import copy
import json
import os
import re
import sys

sys.dont_write_bytecode = True


def find_repo(start):
    d = os.path.abspath(start)
    while True:
        if os.path.isfile(os.path.join(d, "tools", "seallink_verifier.py")):
            return d
        nd = os.path.dirname(d)
        if nd == d:
            raise SystemExit("NOT REPRODUCED: could not locate repo root (tools/seallink_verifier.py)")
        d = nd


ap = argparse.ArgumentParser()
ap.add_argument("--repo", default=None)
args = ap.parse_args()
REPO = os.path.abspath(args.repo) if args.repo else find_repo(os.path.dirname(__file__))
sys.path.insert(0, os.path.join(REPO, "tools"))
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402
import build_refusal_matrix as rm  # noqa: E402

# ---------------------------------------------------------------- prose evidence
spec = open(os.path.join(REPO, "spec", "SPEC-04-origin-and-guardianship.md"), encoding="utf-8").read().split("\n")


def cite(pattern):
    for i, line in enumerate(spec, 1):
        if pattern in line:
            return i
    return None


cites = {
    "adult privacy: MUST NOT require opening majority_unix": cite("MUST skip `credible_utc_interval` AND MUST NOT require opening `majority_unix`"),
    "D20-FIX-04 fail-closed only if NOT 'already locked out by capacity/1'": cite("neither already locked out by `capacity/1` nor already State-4 autonomous before `h_cancel`"),
    "State-4 adult MAY cancel a subsequent rogue 0x0c": cite("an already-emancipated State-4 adult MAY cancel a subsequent rogue `0x0c`"),
    "calendar-majority 0x0c path needs block_times[h_promo] >= T": cite("verifiers check `block_times[h_promo] >= T` once against historical block `MTP`"),
}
for k, v in cites.items():
    print(f"SPEC-04:{v}  {k}")
if None in cites.values():
    print("NOT REPRODUCED: prose anchors changed")
    sys.exit(1)

# ---------------------------------------------------------------- scenario


def h32(label):
    return sl.sha256(("guard01:" + label).encode()).hex()


def kp(label):
    sk = sl.deterministic_privkey("guard01:" + label)
    return {"sk": sk, "comp": sl.compressed_pubkey(sk)}


def spk(pol):
    return sl.compile_script_policy(pol)[0].hex()


of = rm._base_origin_fixture()
ch = of["chain"]
ob = of["origin_bundle"]
op = ob["origin"]["payload"]
oid = of["_origin_id"]
T = of["_maj_unix"]
rec_seal = op["name_recovery"]["recovery_seal"]
rec_pol = rec_seal["script_policy"]
stat_seal = op["status_seal"]
b1_id = sl.object_id(ob["name_binding"])
D = op["name_recovery"]["delay_blocks"]
assert "guardian_policy" in op and "majority_commitment" in op["claims"], "fixture is not a ward person origin"
assert ob.get("opened_majority_unix") == T, "fixture opening missing"


def blk(h):
    for bh, hh in ch["blocks"].items():
        if hh == h:
            return bh
    bh = h32("blk%d" % h)
    ch["blocks"][bh] = h
    return bh


T0 = 1795220000
H_T = 749200  # first height whose MTP is >= T in this synthetic chain


def bt(h):
    return T0 if h < H_T else T + (h - H_T) * 600


def conf(rec, h):
    rec["confirmed_height"] = h
    rec["block_hash"] = blk(h)
    rec["block_time"] = bt(h)
    return rec


ch.setdefault("block_times", {})


def add_name(name, pol, first_h, upd_h):
    reg = {"txid": h32("reg:" + name), "vout": 0}
    nh = sv.make_name_history(name, reg, pol, {"link": {"origin": oid}}, first_height=first_h, update_height=upd_h,
                              firstupdate_self_funded=True)
    for u in nh["updates"]:
        conf(u, u["confirmed_height"])
    ch["names"][name] = nh
    return reg


def rec_binding(name, reg, pol, seq, prev_id):
    return {"binding_mode": "recovery", "genesis": rm.GENESIS_MAIN, "name": name, "network": "main",
            "next_recovery_policy": rec_pol, "next_recovery_vout": 0, "origin_id": oid, "owner_policy": pol,
            "registration": reg, "seq": seq, "supersedes_binding_id": prev_id, "type": "seallink-name-binding/1"}


def spend_rec(prev_op, binding, h, tag):
    txid = h32("trec:" + tag)
    ch["txs"][prev_op["txid"]]["outputs"][str(prev_op["vout"])]["spent_by_txid"] = txid
    ch["txs"][txid] = conf({"inputs": [rm.make_policy_input(prev_op["txid"], prev_op["vout"], rec_pol)],
                            "opreturn_hex": rm.encode_0c(binding).hex(),
                            "outputs": {"0": {"script_pubkey_hex": spk(rec_pol)}}}, h)
    return txid


# (2) adult's own post-T recovery B_1 -> B_2
K2 = {"kind": "key", "pk": kp("adult-K2")["comp"]}
h_rec1 = 749100
h_promo1 = h_rec1 + D
b2_reg = add_name("id/leo-adult", K2, 749080, 749090)
B2 = rec_binding("id/leo-adult", b2_reg, K2, 2, b1_id)
t_rec1 = spend_rec({"txid": rec_seal["txid"], "vout": rec_seal["vout"]}, B2, h_rec1, "1")
ch["block_times"][str(h_promo1)] = bt(h_promo1)
assert bt(h_promo1) >= T > bt(h_rec1)

# (3) capacity/1 after the majority emancipation
h_cap = 749300
assert h_cap > h_promo1
K = {"kind": "key", "pk": kp("cap-K")["comp"]}
cap_p = {"type": "seallink-capacity/1", "network": "main", "genesis": rm.GENESIS_MAIN, "origin_id": oid, "issuer": op["issuer"],
         "status_prev_outpoint": {"txid": stat_seal["txid"], "vout": stat_seal["vout"]}, "next_status_vout": 0,
         "next_status_policy": stat_seal["script_policy"], "subject_new_owner_policy": K, "basis_sha256": h32("basis"),
         "issued_at": bt(h_cap)}
cap_env = sl.sign_envelope(cap_p, [of["_keys"]["reg_cred"]["sk"]])
t_cap = h32("tcap")
ch["txs"][stat_seal["txid"]]["outputs"][str(stat_seal["vout"])]["spent_by_txid"] = t_cap
ch["txs"][t_cap] = conf({"inputs": [rm.make_policy_input(stat_seal["txid"], stat_seal["vout"], stat_seal["script_policy"])],
                         "opreturn_hex": sl.encode_opreturn(0x09, sl.content_addr(cap_env)).hex(),
                         "outputs": {"0": {"script_pubkey_hex": spk(stat_seal["script_policy"])}}}, h_cap)

# (4) rogue disposer+arbiter recovery B_2 -> B_3 (thief key K3)
K3 = {"kind": "key", "pk": kp("thief-K3")["comp"]}
h_rec2 = 749400
h_promo2 = h_rec2 + D
b3_reg = add_name("id/leo-thief", K3, 749380, 749390)
B3 = rec_binding("id/leo-thief", b3_reg, K3, 3, sl.object_id(B2))
spend_rec({"txid": t_rec1, "vout": 0}, B3, h_rec2, "2")
ch["block_times"][str(h_promo2)] = bt(h_promo2)

# (5) adult (owner of B_2) vetoes with owner-authored 0x10(B_3) inside [h_rec2, h_promo2)
h_cancel = 749450
assert h_rec2 <= h_cancel < h_promo2
u2 = ch["names"]["id/leo-adult"]["updates"]
p2 = u2[-1]
u2.append(conf({"op": "NAME_UPDATE", "opreturn_hex": sl.encode_opreturn(0x10, sl.object_id(B3)).hex(),
                "output_script_hex": p2["output_script_hex"], "owner_policy": p2["owner_policy"],
                "prev_input": {"sighash_bytes": [1], "txid": p2["txid"], "vout": 0, "witness_policy": p2["owner_policy"]},
                "txid": h32("0x10"), "vout": 0}, h_cancel))

tip = 749700
ch["tip_height"] = tip
ch["tip_hash"] = blk(tip)
ch["best_header_height"] = tip
ch["tip_header_time"] = bt(tip)
ch["tip_median_time_past"] = bt(tip)
ch["tip_first_sight"] = bt(tip) + 5
ch["now"] = bt(tip) + 10
ch["clock_watermark"] = bt(tip) - 1000
ch["credible_utc_interval"] = [bt(tip), bt(tip) + 20]
ch["observation_bracket"] = {"consistent": True, "start": {"height": tip, "hash": ch["tip_hash"]},
                             "end": {"height": tip, "hash": ch["tip_hash"]}}
ch["comparison_peers"] = [{"id": "peer-1", "healthy": True, "height": tip, "hash_at_tip": ch["tip_hash"]}]

ob["recovery_bindings"] = [B2, B3]
ob["capacity_record"] = cap_env


def run(bundle, label):
    v = sv.Tier1Verifier(trusted_origin_issuer_pins=of["trusted_origin_issuer_pins"])
    st, err = v.verify_origin_and_status(copy.deepcopy(bundle), sv.ChainView(copy.deepcopy(ch)))
    if err:
        print(f"{label}: REFUSE {err}")
        return None
    eff = st["effective_binding"]["owner_policy"]
    print(f"{label}: ADMIT capacity={st['capacity']} active_binding={st['binding']['name']} seq={st['binding']['seq']} "
          f"effective_owner_pk={eff.get('pk')} emancipated_by_majority={st.get('emancipated_by_majority')} "
          f"recovery_events={[e.get('outcome') for e in st.get('recovery_events', [])]}")
    return st


with_open = copy.deepcopy(ob)
no_open = copy.deepcopy(ob)
no_open.pop("opened_majority_unix")
no_open.pop("majority_salt_hex")
print("bundles differ only in:", sorted(set(with_open) ^ set(no_open)))
print(f"T={T} h_promo1={h_promo1} (MTP {bt(h_promo1)} >= T) h_cap={h_cap} h_rec2={h_rec2} h_cancel={h_cancel} h_promo2={h_promo2} tip={tip}")
a = run(with_open, "A (opening presented)")
b = run(no_open, "B (opening withheld) ")

if (a and b and a["binding"]["name"] == "id/leo-adult" and b["binding"]["name"] == "id/leo-thief"
        and a["effective_binding"]["owner_policy"] == K2 and b["effective_binding"]["owner_policy"] == K3):
    print("CONFIRMED: one confirmed chain admits two different autonomous bindings - B_2 (adult K2) when the optional "
          "majority opening is presented, B_3 (rogue disposer+arbiter recovery, thief K3) when it is withheld - because "
          "the D20-FIX-04 fail-closed rule is skipped once capacity/1 lock-out applies, although that lock-out is itself "
          "overridden by a T-dependent prior State-4 emancipation.")
    sys.exit(0)
print("NOT REPRODUCED: both presentations converge")
sys.exit(1)
