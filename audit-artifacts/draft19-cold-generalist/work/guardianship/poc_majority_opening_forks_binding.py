#!/usr/bin/env python3
"""PoC GUARD-02 — the "100% chain-only" binding/emancipation automaton takes the OPTIONAL off-chain majority opening
(`opened_majority_unix`) as a hidden input: presenting vs. withholding it flips a `0x10` cancel between "locked out"
and "valid", so ONE confirmed chain + ONE origin yields TWO different `ADMIT_AUTONOMOUS` identities (two different
active bindings / names / owner keys for the same `origin_id`).

Claim
-----
For a `person` ward the State-3 lockout of a former guardian's `0x10 RECOVERY_CANCEL` is conditioned on the
majority opening being *presented* ("when `claims.majority_commitment` is opened to `T`").  D19-DEC-3C ("adult privacy")
then orders verifiers NOT to require that opening once State 4 was reached through `capacity/1`.  Combining both:
  * presenter A shows `(salt, majority_unix=T)`  -> the post-T `0x10` is locked out -> the post-majority `0x0c` promotes
    `B_2` -> State 4 on `B_2` (sticky, `h_emancipated = 749744`).
  * presenter B withholds the opening            -> the very same `0x10` is VALID -> `B_1` is restored -> a later
    `capacity/1` + handover on `B_1` reaches State 4 on `B_1`, and the verifier "MUST NOT require opening".
Both presentations are admitted by the same conformant verifier on the same chain view; each asserts a different
`(name, registration, owner_policy)` as THE live identity of the origin.  "State-4 autonomy is strictly sticky at the
origin_id level" and "every verifier with the same blockchain view agrees 100%" are both false.

Normative citations (tag v1.0.0-draft.19)
-----------------------------------------
- spec/SPEC-04-origin-and-guardianship.md:208  "On-chain state ... MUST be a 100% pure function of blockchain data alone"
- spec/SPEC-04-origin-and-guardianship.md:214  0x10 lockout "when `claims.majority_commitment` is opened to `T`,
  `cancel_block_time` ... MUST be present and strictly `< T`"
- spec/SPEC-04-origin-and-guardianship.md:177  "verifiers MUST skip `credible_utc_interval` AND MUST NOT require opening
  `majority_unix` for life" (capacity/1 paths);  :193 "strictly sticky at the `origin_id` level"
- spec/SPEC-04-origin-and-guardianship.md:246  "Every verifier with the same blockchain view agrees 100% on
  `(active_id, active_seq, active_reg, ...)` with zero split-brain"
- decisions/ADR-019-guardianship-in-core-and-one-way-capacity.md:29 and
  decisions/ADR-020-two-stage-guardian-succession-and-authority-reg-pins.md:33  "Once confirmed in sticky adult
  `State 4`, autonomous evaluations no longer depend on `OQ-001` or `majority_unix` disclosure" (unqualified; false for
  the majority path, see step 0)
- tools/seallink_verifier.py:5437-5439  opening absent -> `majority_opening_missing = True` (deferred, not refused)
- tools/seallink_verifier.py:5692-5695  `locked_by_maj = (opened_majority is not None) and ...`  (no opening -> no lockout)
- tools/seallink_verifier.py:6570-6572  the deferred refusal is skipped as soon as `is_autonomous` is set

Scenario
--------
Published case `d10-h6-rotated-former-guardian-w1-to-w2-still-locked-out-0x10` (vectors/security-conformance.json,
expected ADMIT_AUTONOMOUS on B_2): majority T = 2_000_000_000; 0x0c recovery @749600 to `id/child-leo-rec`; former
guardian's 0x10 @749610 (block_time T+50); maturity @749744 (block_time T+100).
ADDED confirmed facts (nothing removed): `seallink-capacity/1` @749800 signed by the origin's capacity authority and
spending `status_seal`, naming a fresh key K_x; `id/child-leo` transferred W2 -> K_x @749810; K_x self-update @749820.
(Who must cooperate: the capacity authority issuing a late/misdirected capacity/1 and the former guardian who still
holds the old name key — the exact "colluding custodians" case §5.1 says State 4 is designed to defeat.)
"""
from __future__ import annotations

import argparse
import copy
import json
import os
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

import build_refusal_matrix as rm  # noqa: E402  (deterministic fixture keys only; nothing is written)
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

CASE_ID = "d10-h6-rotated-former-guardian-w1-to-w2-still-locked-out-0x10"
suite = json.load(open(os.path.join(ROOT, "vectors", "security-conformance.json")))
case = next(c for c in suite["cases"] if c["id"] == CASE_ID)
chain = copy.deepcopy(case["inputs"]["chain"])
pristine_chain = copy.deepcopy(case["inputs"]["chain"])
bundle_T = copy.deepcopy(case["inputs"]["origin_bundle"])
pristine_bundle_noT = {k: v for k, v in copy.deepcopy(case["inputs"]["origin_bundle"]).items()
                       if k not in ("opened_majority_unix", "majority_salt_hex")}
pins = case["inputs"]["trusted_origin_issuer_pins"]
op = bundle_T["origin"]["payload"]
origin_id = sl.object_id(op)
T = bundle_T["opened_majority_unix"]


def h32(tag: str) -> str:
    return sl.sha256(("guard-02:" + tag).encode()).hex()


def add_block(height: int, block_time: int) -> str:
    bh = h32(f"block:{height}")
    chain["blocks"][bh] = height
    chain.setdefault("block_times", {})[str(height)] = block_time
    return bh


# ---- (1) seallink-capacity/1 by the origin's own capacity authority, spending status_seal with 0x09 @749800
reg_cred = rm._kp("o-reg-cred")
assert reg_cred["xonly"] == op["issuer"]["role_policy"]["pks"][0], "fixture key drift"
k_x = {"kind": "key", "pk": sl.compressed_pubkey(sl.deterministic_privkey("guard-02:k-x"))}
ss = op["status_seal"]
cap_payload = {
    "basis_sha256": h32("cap-basis"),
    "genesis": op["genesis"],
    "issued_at": 2000000600,
    "issuer": op["issuer"],
    "network": op["network"],
    "next_status_policy": ss["script_policy"],
    "next_status_vout": 0,
    "origin_id": origin_id,
    "status_prev_outpoint": {"txid": ss["txid"], "vout": ss["vout"]},
    "subject_new_owner_policy": k_x,
    "type": "seallink-capacity/1",
}
cap_env = sl.sign_envelope(cap_payload, [reg_cred["sk"]])
cap_txid = h32("cap-tx")
H_CAP, H_XFER, H_SELF = 749800, 749810, 749820
chain["txs"][ss["txid"]]["outputs"][str(ss["vout"])]["spent_by_txid"] = cap_txid
chain["txs"][cap_txid] = {
    "block_hash": add_block(H_CAP, T + 700), "block_time": T + 700, "confirmed_height": H_CAP,
    "inputs": [rm.make_policy_input(ss["txid"], ss["vout"], ss["script_policy"])],
    "outputs": {
        "0": {"script_pubkey_hex": sl.compile_script_policy(ss["script_policy"])[0].hex(), "value_sat": 1000},
        "1": {"script_pubkey_hex": sl.encode_opreturn(0x09, sl.content_addr(cap_env)).hex(), "value_sat": 0},
    },
}

# ---- (2) handover on the OLD name id/child-leo: former guardian W2 -> K_x, then K_x self-update
b1_updates = chain["names"]["id/child-leo"]["updates"]
w2_u = b1_updates[-1]
kx_spk = sl.compile_script_policy(k_x)[0]
val = sl.jcs_encode({"link": {"origin": origin_id}})


def name_update(txid: str, height: int, bt: int, prev: dict, witness_policy: dict) -> dict:
    return {
        "block_hash": add_block(height, bt), "block_time": bt, "confirmed_height": height, "op": "NAME_UPDATE",
        "output_script_hex": sl.encode_name_output("NAME_UPDATE", kx_spk, name=b"id/child-leo", value=val).hex(),
        "owner_policy": copy.deepcopy(k_x),
        "prev_input": {"sighash_bytes": [1], "txid": prev["txid"], "vout": prev["vout"], "witness_policy": copy.deepcopy(witness_policy)},
        "txid": txid, "vout": 0,
    }


u_xfer = name_update(h32("b1-xfer"), H_XFER, T + 710, w2_u, w2_u["owner_policy"])
u_self = name_update(h32("b1-self"), H_SELF, T + 720, u_xfer, k_x)
b1_updates.extend([u_xfer, u_self])

bundle_T["capacity_record"] = cap_env
bundle_noT = copy.deepcopy(bundle_T)
bundle_noT.pop("opened_majority_unix")
bundle_noT.pop("majority_salt_hex")

verifier = sv.Tier1Verifier(trusted_origin_issuer_pins=pins)


def run(label: str, bundle: dict):
    st, err = verifier.verify_origin_and_status(copy.deepcopy(bundle), sv.ChainView(copy.deepcopy(chain)))
    if err:
        print(f"{label:38s} -> REFUSE {err}")
        return None
    eb = st["effective_binding"]
    outcomes = [e.get("outcome") for e in st.get("recovery_events", [])]
    print(f"{label:38s} -> capacity={st['capacity']}  name={eb['name']}  seq={st['binding']['seq']}  "
          f"owner={json.dumps(eb['owner_policy'], sort_keys=True)}  recovery_events={outcomes}")
    return st


# ---- step 0: the PUBLISHED case, nothing added — a State-4 adult emancipated on the calendar-majority path
_st0, err0 = verifier.verify_origin_and_status(pristine_bundle_noT, sv.ChainView(pristine_chain))
print("step 0 — published case as-is (State 4 reached via post-majority 0x0c, no capacity/1):")
print(f"  with the opening    -> published expectation {case['expected_verdict']}")
print(f"  opening WITHHELD    -> {'REFUSE ' + err0 if err0 else 'ADMIT'}   "
      "(ADR-019:29 / ADR-020:33 promise State-4 adults never disclose majority_unix; on this path they must, for life)")
print()
print(f"step 1 — same chain + capacity/1 @ {H_CAP} + handover of the OLD name")
print(f"origin_id = {origin_id}   (majority T = {T}; 0x10 block_time = T+50; capacity/1 @ {H_CAP})")
st_T = run("presenter A: opening PRESENTED", bundle_T)
st_N = run("presenter B: opening WITHHELD", bundle_noT)

ok = (
    err0 == "ORIGIN_STATUS_INCOMPLETE"
    and st_T is not None and st_N is not None
    and st_T["capacity"] == "autonomous" and st_N["capacity"] == "autonomous"
    and st_T["origin_id"] == st_N["origin_id"] == origin_id
    and st_T["effective_binding"]["registration"] != st_N["effective_binding"]["registration"]
    and st_T["effective_binding"]["owner_policy"] != st_N["effective_binding"]["owner_policy"]
)
print()
if ok:
    print("CONFIRMED: same confirmed chain + same origin are ADMIT_AUTONOMOUS under two different active bindings "
          f"({st_T['effective_binding']['name']} vs {st_N['effective_binding']['name']}) depending only on whether the "
          "optional majority opening is presented")
    sys.exit(0)
print("NOT REPRODUCED: both presentations did not resolve to two different autonomous bindings")
sys.exit(1)
