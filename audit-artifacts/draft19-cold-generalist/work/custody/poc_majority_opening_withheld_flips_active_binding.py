#!/usr/bin/env python3
"""CUSTODY-09 — the State-3 `0x10` lockout is decided from the presenter-supplied `opened_majority_unix`;
withholding it turns a void former-guardian veto into a valid one. Because State-4 adults "MUST NOT" be asked
for that opening, two bundles for the SAME confirmed chain yield two DIFFERENT definitive active bindings.

Claim
-----
`_check_0x10_at_h` computes `locked_by_maj = (opened_majority is not None) and (...)`. If the bundle omits
`opened_majority_unix`/`majority_salt_hex`, a post-majority 0x10 by the former guardian is treated as a valid
cancel (fail-OPEN). Normally the missing opening ends in `ORIGIN_STATUS_INCOMPLETE`, but D19-DEC-3C skips that
requirement as soon as the origin is autonomous. If a `capacity/1` handover later completes on B_1, the walk
that honoured the void veto ends ADMIT_AUTONOMOUS on B_1, while the walk with the opening ends ADMIT_AUTONOMOUS
on the recovered name.

Chain (all confirmed; base = published vector d10-h6-rotated-former-guardian-w1-to-w2-still-locked-out-0x10):
  T (majority) passed; 0x0c recovery to `id/child-leo-rec` @749600 (delay 144);
  former guardian's 0x10 on `id/child-leo` @749610 with block MTP >= T (State 3 -> void);
  recovery promotes @749744 and the subject is emancipated on `id/child-leo-rec`;
  later `capacity/1` @749900 naming K_s, B_1 transferred to K_s @749910, K_s self-update @749920.

  bundle A = {..., opened_majority_unix, majority_salt_hex, capacity_record} -> ADMIT_AUTONOMOUS, active id/child-leo-rec
  bundle B = {..., capacity_record}  (opening withheld, as an adult may)   -> ADMIT_AUTONOMOUS, active id/child-leo (K_s)

Whoever holds K_s (the subject, or a key planted through a deceived/compromised capacity authority together
with the former guardian) can therefore act as the origin on the name that fully informed verifiers consider
permanently superseded, and the subject can repudiate either face by choosing the bundle.

Normative citations (tag v1.0.0-draft.19)
-----------------------------------------
* spec/SPEC-04-origin-and-guardianship.md:208  on-chain state "MUST be a 100% pure function of blockchain data alone"
* spec/SPEC-04-origin-and-guardianship.md:246  "Every verifier with the same blockchain view agrees 100% on
                                                (active_id, active_seq, active_reg, ...) with zero split-brain"
* spec/SPEC-04-origin-and-guardianship.md:214  State-3 lockout "(... when claims.majority_commitment is opened to T,
                                                cancel_block_time MUST be present and strictly < T, failing closed
                                                as locked out if omitted ...)"
* spec/SPEC-04-origin-and-guardianship.md:192  former guardians lose the 0x10 veto immediately upon entering State 3
* spec/SPEC-04-origin-and-guardianship.md:40,177,193  once State 4 is reached verifiers "MUST NOT require opening
                                                majority_unix"
* spec/SPEC-04-origin-and-guardianship.md:225  after promotion "B_k permanently superseded"
* tools/seallink_verifier.py:5433-5439         opening absent -> `majority_opening_missing`, opened_majority = None
* tools/seallink_verifier.py:5691-5712         `locked_by_maj = (opened_majority is not None) and ...`
* tools/seallink_verifier.py:6569-6572         the missing opening is only checked `if not is_autonomous`
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import sys
from pathlib import Path
from typing import Any


def _find_repo(start: Path) -> Path:
    for p in [start, *start.parents]:
        if (p / "tools" / "seallink_verifier.py").is_file():
            return p
    raise SystemExit("repo root (tools/seallink_verifier.py) not found; pass --repo")


_ap = argparse.ArgumentParser()
_ap.add_argument("--repo")
_args = _ap.parse_args()
REPO = Path(_args.repo).resolve() if _args.repo else _find_repo(Path(__file__).resolve().parent)
sys.dont_write_bytecode = True
sys.path.insert(0, str(REPO / "tools"))

import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402
import build_refusal_matrix as rm  # noqa: E402

BASE_ID = "d10-h6-rotated-former-guardian-w1-to-w2-still-locked-out-0x10"


def h32(label: str) -> str:
    return hashlib.sha256(("custody-09-" + label).encode()).hexdigest()


def spk(pol: dict[str, Any]) -> str:
    return sl.compile_script_policy(pol)[0].hex()


def main() -> int:
    cases = {c["id"]: c for c in json.load(open(REPO / "vectors" / "security-conformance.json"))["cases"]}
    c = copy.deepcopy(cases[BASE_ID])
    inp = c["inputs"]
    ch, ob = inp["chain"], inp["origin_bundle"]
    op = ob["origin"]["payload"]
    oid = sl.object_id(op)
    T = ob["opened_majority_unix"]
    # the published fixtures use deterministic test keys; this is the capacity authority (= origin issuer) cred key
    reg_sk = rm._base_origin_fixture()["_keys"]["reg_cred"]["sk"]
    assert sl.xonly_pubkey(reg_sk) in op["issuer"]["role_policy"]["pks"]

    b1 = ch["names"]["id/child-leo"]["updates"]
    cancel = b1[-1]
    print(f"majority T = {T}; former guardian's 0x10 on id/child-leo @ {cancel['confirmed_height']} with block MTP {cancel['block_time']} (>= T: {cancel['block_time'] >= T})")

    k_s = {"kind": "key", "pk": sl.compressed_pubkey(sl.deterministic_privkey("custody-09:K_s"))}
    st = op["status_seal"]

    def blk(h: int, mtp: int) -> str:
        bh = h32(f"blk-{h}")
        ch["blocks"][bh] = h
        ch.setdefault("block_times", {})[str(h)] = mtp
        return bh

    h_cap, h_xfer, h_self = 749900, 749910, 749920
    cap = sl.sign_envelope({
        "basis_sha256": h32("basis"), "genesis": op["genesis"], "issued_at": T + 300, "issuer": op["issuer"], "network": "main",
        "next_status_policy": st["script_policy"], "next_status_vout": 0, "origin_id": oid,
        "status_prev_outpoint": {"txid": st["txid"], "vout": st["vout"]},
        "subject_new_owner_policy": k_s, "type": "seallink-capacity/1",
    }, [reg_sk])
    cap_tx = h32("capacity-tx")
    ch["txs"][st["txid"]]["outputs"][str(st["vout"])]["spent_by_txid"] = cap_tx
    ch["txs"][cap_tx] = {
        "confirmed_height": h_cap, "block_hash": blk(h_cap, T + 400), "block_time": T + 400,
        "inputs": [rm.make_policy_input(st["txid"], st["vout"], st["script_policy"])],
        "outputs": {"0": {"script_pubkey_hex": spk(st["script_policy"])},
                    "1": {"script_pubkey_hex": sl.encode_opreturn(0x09, sl.content_addr(cap)).hex(), "value_sat": 0}},
    }
    val = sl.parse_name_output(bytes.fromhex(cancel["output_script_hex"]))["value"].encode()
    out_ks = sl.encode_name_output("NAME_UPDATE", bytes.fromhex(spk(k_s)), name=b"id/child-leo", value=val).hex()
    t_xfer, t_self = h32("handover-transfer"), h32("handover-self-update")
    b1.append({"block_hash": blk(h_xfer, T + 410), "block_time": T + 410, "confirmed_height": h_xfer, "op": "NAME_UPDATE",
               "output_script_hex": out_ks, "owner_policy": k_s,
               "prev_input": {"sighash_bytes": [1], "txid": cancel["txid"], "vout": cancel["vout"], "witness_policy": cancel["owner_policy"]},
               "txid": t_xfer, "vout": 0})
    b1.append({"block_hash": blk(h_self, T + 420), "block_time": T + 420, "confirmed_height": h_self, "op": "NAME_UPDATE",
               "output_script_hex": out_ks, "owner_policy": k_s,
               "prev_input": {"sighash_bytes": [1], "txid": t_xfer, "vout": 0, "witness_policy": k_s}, "txid": t_self, "vout": 0})
    ob["capacity_record"] = cap

    def run(bundle: dict[str, Any]) -> Any:
        v = sv.Tier1Verifier(trusted_origin_issuer_pins=inp["trusted_origin_issuer_pins"])
        s, err = v.verify_origin_and_status(bundle, sv.ChainView(ch))   # identical ChainView for every bundle
        if err is not None:
            return err
        eff = s["effective_binding"]["owner_policy"]
        return {"verdict": "ADMIT_" + s["capacity"].upper(), "active_binding": s["binding"]["name"], "binding_id": sl.object_id(s["binding"])[:12],
                "effective_owner_is_K_s": eff == k_s, "recovery_events": [e["outcome"] for e in s.get("recovery_events", [])]}

    bundle_a = ob
    bundle_b = {k: v for k, v in ob.items() if k not in ("opened_majority_unix", "majority_salt_hex")}
    r_a, r_b = run(bundle_a), run(bundle_b)
    print("bundle A (majority opening disclosed):", r_a)
    print("bundle B (majority opening withheld) :", r_b)
    ok = (
        isinstance(r_a, dict) and isinstance(r_b, dict)
        and r_a["verdict"] == "ADMIT_AUTONOMOUS" and r_b["verdict"] == "ADMIT_AUTONOMOUS"
        and r_a["active_binding"] == "id/child-leo-rec" and r_a["recovery_events"] == ["promoted"]
        and r_b["active_binding"] == "id/child-leo" and r_b["recovery_events"] == ["cancelled_restored"] and r_b["effective_owner_is_K_s"]
    )
    print()
    if ok:
        print("CONFIRMED: same confirmed chain, two definitive verdicts - with the majority opening the origin is ADMIT_AUTONOMOUS on id/child-leo-rec (veto void), without it ADMIT_AUTONOMOUS on the superseded id/child-leo (veto honoured)")
        return 0
    print("NOT REPRODUCED: see output")
    return 1


if __name__ == "__main__":
    sys.exit(main())
