#!/usr/bin/env python3
"""PoC GUARD-09 — an issuer's `0x0b(role=cred, h_c)` compromise break retroactively voids UTXO-authenticated status-spine
transitions that can never be re-anchored: an emancipated State-4 adult whose `seallink-capacity/1` was anchored at
`h_cap >= h_c` becomes `CRED_ISSUER_CLOSED` forever, although the origin itself (`h_origin < h_c`) stays valid and the
`status_seal` spend was authenticated by dedicated L1 keys the cred-key thief never had.

Claim
-----
`0x0b` is designed for re-issuable documents ("anchored at `h_anchor >= h_c`" die, the issuer signs fresh ones).
`seallink-capacity/1` (and `seallink-guardian-roster/1`, `seallink-guardian/1`, `seallink-end/1`) are different: each
is committed by a transaction that CONSUMES a single-use seal (`status_seal`, `roster_seal`, slot UTXO).  When the
cred policy that signed the record is later broken with `h_c <= h_anchor`, the record is void but the seal is already
spent with a commitment to exactly that record — a replacement signed under the new policy cannot be anchored.  Result:
  * capacity/1 in `[h_c, declaration]`  -> the adult is `CRED_ISSUER_CLOSED` for life ("strictly sticky" State 4 is gone,
    no second emancipation path exists, `end/1` is unreachable too);
  * 0x0f roster record in that window    -> the ward's roster spine is dead (published vector
    `d7-roster-0x0f-issuer-0x0b-compromised-refuse`);
  * 0x12/0x0d guardian records           -> slots `contested_burned`.
An honest registry whose cred key leaked therefore has to choose between leaving the thief's forged ORIGINS valid
(`h_c` late) and permanently destroying every lawful emancipation / roster change / appointment since the leak
(`h_c` early).  draft.19 already fixed exactly this class for `0x14` logs (D19-DEC-1C: "`0x0b` ... NEVER retroactively
kills the `0x14` checkpoint spine! Checkpoint headers are UTXO-authenticated by `log_seal` + `link.<role>` active at
`h_cp`") but not for the origin status / roster / slot spines.

Normative citations (tag v1.0.0-draft.19)
-----------------------------------------
- spec/SPEC-04-origin-and-guardianship.md:44   capacity/1 verified against the authority's `link.cred` at anchor height
- spec/SPEC-04-origin-and-guardianship.md:47   spine signatures "resolved at anchor height (bounded by `0x0b` `h_c`)"
- spec/SPEC-04-origin-and-guardianship.md:162  SL-ORIG-008 "... at their confirmed anchor height, bounded by `0x0b` (`h_c`)"
- spec/SPEC-04-origin-and-guardianship.md:193  "State-4 autonomy is **strictly sticky** at the `origin_id` level"
- spec/SPEC-05-contracts-and-credentials.md:109  D19-DEC-1C carve-out for the `0x14` checkpoint spine only
- spec/SPEC-05-contracts-and-credentials.md:221  "setting `h_c` too early invalidates legitimate historical documents"
- tools/seallink_verifier.py:5403-5414  capacity issuer check -> `CRED_ISSUER_CLOSED` is returned verbatim
- vectors/security-conformance.json  `bnd-origin-capacity-record-issuer-0x0b-closed-refuse` (behaviour is mandated)

Scenario
--------
Published case `d19-dec3c-sticky-adult-state4-no-majority-no-utc-admit` (ADMIT_AUTONOMOUS: origin @749000,
capacity/1 @750002, handover, self-update).  ADDED: one owner-authored `NAME_UPDATE` of the issuer `id/civil-registry`
at height 750099 carrying `0x0b(cred, h_c)` for several `h_c`.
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

import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

CASE_ID = "d19-dec3c-sticky-adult-state4-no-majority-no-utc-admit"
suite = json.load(open(os.path.join(ROOT, "vectors", "security-conformance.json")))
case = next(c for c in suite["cases"] if c["id"] == CASE_ID)
inp = case["inputs"]
chain, bundle = inp["chain"], inp["origin_bundle"]
op = bundle["origin"]["payload"]
iss = op["issuer"]
ss = op["status_seal"]
h_origin = chain["txs"][bundle["origin_anchor_txid"]]["confirmed_height"]
cap_txid = chain["txs"][ss["txid"]]["outputs"][str(ss["vout"])]["spent_by_txid"]
h_cap = chain["txs"][cap_txid]["confirmed_height"]
H_INCL = chain["tip_height"] - 1
verifier = sv.Tier1Verifier(trusted_origin_issuer_pins=inp["trusted_origin_issuer_pins"])


def with_break(h_c: int) -> dict:
    cs = copy.deepcopy(chain)
    rec = cs["names"][iss["name"]]
    prev = rec["updates"][-1]
    name_input = {"txid": prev["txid"], "vout": prev["vout"]}
    doc = {"compromised_policy": iss["role_policy"], "genesis": cs["genesis"], "h_c": h_c,
           "issuer": {"name": iss["name"], "registration": iss["registration"]}, "name_input": name_input,
           "role": "cred", "type": "seallink-credential-break/1"}
    by_h = {v: k for k, v in cs["blocks"].items()}
    bh = by_h.get(H_INCL) or sl.sha256(f"guard-09:block:{H_INCL}".encode()).hex()
    cs["blocks"][bh] = H_INCL
    rec["updates"].append({
        "block_hash": bh, "block_time": prev.get("block_time", 1795220000), "confirmed_height": H_INCL, "op": "NAME_UPDATE",
        "owner_policy": prev["owner_policy"], "output_script_hex": prev["output_script_hex"],
        "opreturn_hex": sl.encode_opreturn(0x0B, sl.signing_digest(doc).hex(), h_c=h_c).hex(),
        "prev_input": {"sighash_bytes": [1], "txid": name_input["txid"], "vout": name_input["vout"], "witness_policy": prev["owner_policy"]},
        "txid": sl.sha256(f"guard-09:0x0b:{h_c}".encode()).hex(), "vout": 0,
    })
    return cs


def verdict(cs: dict) -> str:
    st, err = verifier.verify_origin_and_status(copy.deepcopy(bundle), sv.ChainView(cs))
    return err or "ADMIT_" + st["capacity"].upper()


print(f"origin anchored h_origin = {h_origin};  capacity/1 spends status_seal at h_cap = {h_cap};  0x0b mined at {H_INCL}")
print(f"status_seal {ss['txid'][:12]}…:{ss['vout']} is already spent by {cap_txid[:12]}… (commits content_addr of the capacity/1 signed under the old cred policy)\n")
res = {"baseline": verdict(copy.deepcopy(chain))}
print(f"no break                                  -> {res['baseline']}")
for label, h_c in (("h_c = h_cap + 1 (after the emancipation)", h_cap + 1),
                   ("h_c = h_cap     (same block)", h_cap),
                   ("h_c = h_origin + 1 (origin itself survives)", h_origin + 1)):
    res[label] = verdict(with_break(h_c))
    print(f"0x0b(cred) {label:44s} -> {res[label]}")

ok = (
    res["baseline"] == "ADMIT_AUTONOMOUS"
    and res["h_c = h_cap + 1 (after the emancipation)"] == "ADMIT_AUTONOMOUS"
    and res["h_c = h_cap     (same block)"] == "CRED_ISSUER_CLOSED"
    and res["h_c = h_origin + 1 (origin itself survives)"] == "CRED_ISSUER_CLOSED"
)
print()
if ok:
    print("CONFIRMED: an issuer 0x0b(cred) with h_origin < h_c <= h_cap turns a sticky State-4 adult CRED_ISSUER_CLOSED for good — "
          "the status_seal is already consumed by the voided capacity/1, so no replacement can ever be anchored")
    sys.exit(0)
print("NOT REPRODUCED: verdicts differ from the claim")
sys.exit(1)
