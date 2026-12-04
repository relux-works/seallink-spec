#!/usr/bin/env python3
"""Regression of draft.19 B-2 (presenter-supplied `TrustedEpochAnchor` wipes inherited denials / bypasses a
`LOG_COMPROMISED` closure), ported from the draft.19 `poc_tea_presenter_wipes_inherited_denials.py` (which now crashes
because the anchor no longer exists in `log_ctx`) to the draft.20 policy-parameter API.

Scenario (as in draft.19): notary log L1 ends (handover-terminal) with a NON-empty denial SMT. Whoever holds the role +
seal keys hands over to L2 whose signed seq-1 checkpoint declares `predecessor_terminal_denials_root = EMPTY`
(every inherited denial dropped). An item is notarized in L2.

  P1 presenter puts the anchor in log_ctx (schema on)            -> must be refused (closed LogCtx)
  P2 same with enforce_schemas=False                              -> anchor must NOT be honoured (any REFUSE)
  P3 presenter supplies predecessor_chain (self-verifying)        -> must refuse (inherited root mismatch)
  P4 published vector d19-mc5-sri-cross-handover-tea-admit        -> anchor must now be a top-level policy input
  C1 verifier holds LOG_COMPROMISED on L1, POLICY anchor at L2    -> closure behind the anchor must still refuse
  R1 RESIDUAL: verifier pins (as policy) the anchor the OPERATOR publishes for L2, even together with
     expected_log_id = L1                                         -> ADMIT: the anchor's provenance is the only defence,
     and no normative text says how an anchor must be obtained/derived/rotated.

Exit/last line: CONFIRMED iff the residual R1 reproduces (B-2 itself is reported FIXED when P1..P4 and C1 hold).
"""
from __future__ import annotations

import copy
import os
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import loglab  # noqa: E402
from loglab import Lab, Log, finish, res_str  # noqa: E402


def main() -> None:
    repo = loglab.parse_repo_arg()
    lab = Lab(repo)
    sl, sv = lab.sl, lab.sv
    iss = lab.issuer("b2", ("notary",))
    l1 = lab.new_log(iss, "notary", "b2-L1", gen_height=749100)
    old = lab.notary_act(l1, "b2-old-act")
    c1 = l1.checkpoint(749200, entries=[old["leaf"]])
    rev = lab.revocation(l1, old["dk"])
    c2 = l1.checkpoint(749300, entries=[rev["leaf"]], set_kv={old["dk"]: rev["ca"]})
    t1 = l1.checkpoint(749400, terminal=True, handover=True)
    assert t1.p["denials_root"] != sl.smt_root({})

    # dishonest successor: inherits NOTHING
    l2 = Log(lab, iss, "notary", "b2-L2", gen_op={"txid": t1.txid, "vout": 1}, seal_kp=l1.seal_kp, pred=l1, role_kp=l1.role_kp)
    l2.kv = {}
    l2.pred_dr = sl.smt_root({})
    l2.log_id = sl.compute_log_id("main", loglab.GENESIS_MAIN, "notary", iss.name, iss.reg, l2.gen_op,
                                  predecessor_log_id=l1.log_id, predecessor_terminal_denials_root=l2.pred_dr)
    item = lab.notary_act(l2, "b2-new-act")
    d1 = l2.checkpoint(749500, entries=[item["leaf"]])
    d2 = l2.checkpoint(749600)
    ch = lab.chain()
    print(f"L1 terminal denials_root non-empty: {t1.p['denials_root'] != sl.smt_root({})} ; L2 seq1 claims inherited root EMPTY: "
          f"{d1.p['predecessor_terminal_denials_root'] == sl.smt_root({})}")

    def ctx(with_pc: bool) -> dict:
        c = lab.item_log_ctx(l2, item, d1, l2, d2)
        c.pop("predecessor_chain", None)
        if with_pc:
            c["predecessor_chain"] = [l1.pred_entry()]
        return c

    # The anchor an operator would publish for its (dishonest) current epoch L2.
    op_anchor = l2.trusted_epoch_anchor(d1, root=l1)
    v = lab.verifier()
    v_ns = sv.Tier1Verifier(pinned_network="main", pinned_genesis=loglab.GENESIS_MAIN, operator_min_depth=1, enforce_schemas=False)

    lc = ctx(False); lc["trusted_epoch_anchor"] = copy.deepcopy(op_anchor)
    p1 = v.verify_notary_act(copy.deepcopy(item["env"]), None, ch, log_ctx=lc)
    lc = ctx(False); lc["trusted_epoch_anchor"] = copy.deepcopy(op_anchor)
    p2 = v_ns.verify_notary_act(copy.deepcopy(item["env"]), None, ch, log_ctx=lc)
    p2_none = v_ns.verify_notary_act(copy.deepcopy(item["env"]), None, ch, log_ctx=ctx(False))
    p3 = v.verify_notary_act(copy.deepcopy(item["env"]), None, ch, log_ctx=ctx(True))
    print(f"P1 presenter anchor inside log_ctx (schemas on)          -> {res_str(p1)}")
    print(f"P2 same, enforce_schemas=False                            -> {res_str(p2)}   (no anchor at all: {res_str(p2_none)})")
    print(f"P3 presenter predecessor_chain (self-verifying)           -> {res_str(p3)}")

    vc = loglab.vector_case(repo, "d19-mc5-sri-cross-handover-tea-admit")
    p4_top = "trusted_epoch_anchor" in vc["inputs"]
    p4_ctx = "trusted_epoch_anchor" in vc["inputs"].get("log_ctx", {})
    rc = __import__("json").load(open(os.path.join(repo, "schemas", "runner-contract.schema.json"), encoding="utf-8"))
    logctx_has = "trusted_epoch_anchor" in rc["$defs"]["LogCtx"].get("properties", {})
    print(f"P4 vector d19-mc5-sri-cross-handover-tea-admit: anchor top-level={p4_top}, inside log_ctx={p4_ctx}; "
          f"LogCtx schema declares it={logctx_has} (additionalProperties={rc['$defs']['LogCtx'].get('additionalProperties')})")

    j = sv.FencedJournal.from_dict({"chain_scope": ["main", loglab.GENESIS_MAIN], "journal_id": lab.h32("b2-j"), "initial_entries": [
        {"kind": "closure", "body": {"cause": "LOG_COMPROMISED", "observed_at": 1795220000, "observed_height": 750000,
                                     "subject": {"log_id": l1.log_id, "role": "notary", "subject_kind": "log"}}}]})
    c1r = v.verify_notary_act(copy.deepcopy(item["env"]), None, ch, log_ctx=ctx(False), journal=j, trusted_epoch_anchor=copy.deepcopy(op_anchor))
    print(f"C1 L1 durably closed + POLICY anchor at L2               -> {res_str(c1r)}")

    r1 = v.verify_notary_act(copy.deepcopy(item["env"]), None, ch, log_ctx=ctx(False), trusted_epoch_anchor=copy.deepcopy(op_anchor))
    r1e = v.verify_notary_act(copy.deepcopy(item["env"]), None, ch, log_ctx=ctx(False), trusted_epoch_anchor=copy.deepcopy(op_anchor),
                              expected_log_id=l1.log_id)
    r1cp = v.verify_log_checkpoint(copy.deepcopy(d1.env), d1.txid, ch, is_head=False, trusted_epoch_anchor=copy.deepcopy(op_anchor))
    print(f"R1 POLICY anchor = operator-published L2 anchor           -> item {res_str(r1)} ; with expected_log_id=L1 -> {res_str(r1e)} ; "
          f"L2 seq1 checkpoint -> {res_str(r1cp)}")

    fixed = (
        p1.verdict == "REFUSE" and p1.refusal_code == "WIRE_MEMBER"
        and p2.verdict == "REFUSE"  # the anchor is never honoured from log_ctx (refused even with schema enforcement off)
        and p3.verdict == "REFUSE"
        and p4_top and not p4_ctx and not logctx_has
        and c1r.verdict == "REFUSE" and c1r.refusal_code == "LOG_COMPROMISED"
    )
    print(f"draft.19 B-2 presenter channel closed (P1..P4, C1): {fixed}")
    residual = r1.verdict == "ADMIT" and r1e.verdict == "ADMIT" and r1cp.verdict == "ADMIT"
    finish(
        fixed and residual,
        "B-2's presenter path is closed, but a verifier that pins the anchor its log operator publishes accepts a handover that "
        "dropped every inherited denial (ADMIT, even with expected_log_id = L1); anchor provenance is unspecified."
        if fixed else "B-2 presenter channel is NOT closed (see P1..P4/C1 above).",
    )


if __name__ == "__main__":
    main()
