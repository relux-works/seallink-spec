#!/usr/bin/env python3
"""S3-H15: the disposer+arbiter pair can permanently disable voluntary rebinding of the active
binding by intercepting 16 proposals, even when the subject vetoes every one of those recoveries.

Class: I (spec + reference; SPEC-04:244 counts "0x0c intercept" toward the 16-attempt cap and only a
          promotion resets it)
Severity: LOW (requires 16 deliberate interceptions by the trusted recovery pair, each spending the
          recovery-seal continuation; admission under B_1 is unaffected -- the subject only loses the
          ability to leave B_1 voluntarily, and only the same pair can reset the counter by promoting)

Claim
-----
SPEC-04:244: "Each active binding B_k allows at most 16 cancelled, intercepted, or aborted (0x10,
0x0c intercept, or aborted_b2_invalid) 0x13 proposals (the counter resets to 0 whenever active_binding
promotes ...)".  An intercept increments the counter when the 0x0c opens (Phase 3) -- before the
subject's 0x10(H_rec) veto restores B_1 -- so a hostile pair converts each of the subject's
proposals into a burnt attempt without ever succeeding with a recovery.
PoC (base: pinned vector d24-fix08-f18-17th-rebind-past-cap16-inert-admit: 16 cycles of T_offer ->
0x13 -> owner 0x10(cand_id), then a consented 17th 0x13 at 749572 that the vector expects inert).
Each owner 0x10(cand_id) is replaced by: the pair's T_rec spending the recovery-seal continuation one
block after the 0x13 (intercept), and the subject's 0x10(H_rec) one block later (veto, recovery
`cancelled_restored`).  `assert_binding_id = id(B_1)` is the public oracle for "B_1 superseded".
  [defect ] 16 intercepts, all 16 recoveries vetoed  -> 17th consented 0x13 inert, B_1 stays (16 x intercepted_by_0x0c)
  [control] cycle 1's 0x13 frame removed, 15 intercepts -> the 17th 0x13 is live: RECOVERY_FORBIDDEN in
            its window and B_1 superseded after maturity

Spec anchors
  spec/SPEC-04-origin-and-guardianship.md:244 (16-cap counts 0x0c intercepts; reset only on promotion)
  spec/SPEC-04-origin-and-guardianship.md:264 (intercept increments aborted_rebind_count)
Code anchors
  tools/seallink_verifier.py:9698-9713  (Phase 3 intercept: rebind_attempts_on_active += 1 before any veto)
  tools/seallink_verifier.py:9367-9373, :9759-9768 (rebind_attempts_on_active < 16 gates scheduling / precond_ok)

Proposed minimal fix
  Do not charge the subject's budget for an intercept whose recovery is subsequently cancelled by the
  subject's 0x10 (or aborts); charge only owner-side cancels and aborted_b2_invalid, or reset the
  counter when the subject vetoes an intercepting recovery.
"""
from __future__ import annotations

import collections
import copy
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import build_security_suite as bss  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

ID = "S3-H15"
CASE_ID = "d24-fix08-f18-17th-rebind-past-cap16-inert-admit"
B1 = "id/alice-v1"
DUMMY_SIG = "30440220" + "11" * 32 + "0220" + "22" * 32 + "01"


def h32(label: str) -> str:
    return sl.sha256(("audit-s3-h15:" + label).encode()).hex()


def build(base: dict, strip_first_proposal: bool) -> dict:
    c = copy.deepcopy(base)
    inp = c["inputs"]
    ch = inp["chain"]
    pol = inp["origin_bundle"]["origin"]["payload"]["name_recovery"]["recovery_seal"]["script_policy"]
    spk, ws = (x.hex() for x in sl.compile_script_policy(pol))
    rs = inp["origin_bundle"]["origin"]["payload"]["name_recovery"]["recovery_seal"]
    cur = {"txid": rs["txid"], "vout": rs["vout"]}
    proposals, cancels = [], []
    for u in ch["names"][B1]["updates"]:
        for k, o in ch["txs"][u["txid"]]["outputs"].items():
            if o["script_pubkey_hex"].startswith("6a05534c4e4b13"):
                proposals.append((u, k))
            if o["script_pubkey_hex"].startswith("6a05534c4e4b10"):
                cancels.append((u, k))
    assert len(proposals) == 17 and len(cancels) == 16
    if strip_first_proposal:
        u, k = proposals[0]
        del ch["txs"][u["txid"]]["outputs"][k]
        u.pop("opreturn_hex", None)
    for i, (u, k) in enumerate(cancels):
        if strip_first_proposal and i == 0:
            continue
        h_rec = u["confirmed_height"] - 1
        H = h32(f"H{i}")
        trec, bh = h32(f"trec{i}"), h32(f"blk{i}")
        ch["blocks"][bh] = h_rec
        ch["txs"][cur["txid"]]["outputs"][str(cur["vout"])]["spent_by_txid"] = trec
        ch["txs"][trec] = {"block_hash": bh, "confirmed_height": h_rec, "block_time": 1795210000 + i,
                           "inputs": [{"prev_txid": cur["txid"], "prev_vout": cur["vout"], "prevout_script_pubkey_hex": spk,
                                       "script_sig_hex": "", "witness": ["", DUMMY_SIG, DUMMY_SIG, ws]}],
                           "outputs": {"0": {"script_pubkey_hex": spk},
                                       "1": {"script_pubkey_hex": sl.encode_opreturn(0x0C, H, reg_txid_hex=h32(f"t{i}"), reg_vout=0).hex(),
                                             "value_sat": 0}}}
        cur = {"txid": trec, "vout": 0}
        veto = sl.encode_opreturn(0x10, H).hex()          # the subject vetoes the intercepting recovery
        ch["txs"][u["txid"]]["outputs"][k]["script_pubkey_hex"] = veto
        if "opreturn_hex" in u:
            u["opreturn_hex"] = veto
    inp.pop("expect_active_name", None)
    return c


def events(c: dict):
    inp = c["inputs"]
    v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=inp["chain"]["genesis"], operator_min_depth=1,
                         trusted_origin_issuer_pins=inp["trusted_origin_issuer_pins"], enforce_schemas=True, require_jsonschema=True)
    st, err = v.verify_origin_and_status(inp["origin_bundle"], sv.ChainView(inp["chain"]))
    if err:
        return err, None, None
    return (st["binding"]["name"], collections.Counter(e["outcome"] for e in st["voluntary_rebind_events"]),
            collections.Counter(e["outcome"] for e in st["recovery_events"]))


def main() -> int:
    if not sv.jsonschema_available():
        print(f"RESULT: NOT-REPRODUCED {ID}")
        return 1
    doc = json.loads((ROOT / "vectors/security-conformance-01-wire-identity-origin.json").read_text(encoding="utf-8"))
    base = next(c for c in doc["cases"] if c["id"] == CASE_ID)
    b1_id = sl.object_id(base["inputs"]["origin_bundle"]["name_binding"])
    ok = True

    d = build(base, False)
    name, reb, rec = events(d)
    sup = bss.execute_security_case({**copy.deepcopy(d), "inputs": {**copy.deepcopy(d["inputs"]), "assert_binding_id": b1_id}})
    r = bss.execute_security_case({**copy.deepcopy(d), "inputs": {**copy.deepcopy(d["inputs"]), "expect_active_name": B1}})
    print(f"[defect ] 16 intercepts, all vetoed: verdict={r}; active={name}; rebind={dict(reb)}; recovery={dict(rec)}; "
          f"assert(B_1)={sup}")
    ok &= r == ("ADMIT_AUTONOMOUS", None) and reb == {"intercepted_by_0x0c": 16} and rec == {"cancelled_restored": 16}
    ok &= sup == ("ADMIT_AUTONOMOUS", None)

    cc = build(base, True)
    win = bss.execute_security_case({**copy.deepcopy(cc), "inputs": {**copy.deepcopy(cc["inputs"]), "at_height": 749600}})
    sup = bss.execute_security_case({**copy.deepcopy(cc), "inputs": {**copy.deepcopy(cc["inputs"]), "assert_binding_id": b1_id}})
    print(f"[control] first proposal removed, 15 intercepts: 17th 0x13 window -> {win}; assert(B_1) -> {sup}")
    ok &= win == ("REFUSE", "RECOVERY_FORBIDDEN") and sup == ("REFUSE", "ORIGIN_BINDING_INVALID")

    if ok:
        print("Sixteen vetoed recoveries by the pair permanently disable the subject's voluntary rebinding of B_1.")
        print(f"RESULT: CONFIRMED {ID}")
        return 0
    print(f"RESULT: NOT-REPRODUCED {ID}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
