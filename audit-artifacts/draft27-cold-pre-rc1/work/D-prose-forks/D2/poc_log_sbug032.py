"""D2 PoC SBUG-032: verify_log_checkpoint stage order -- vectors/RUNNERS.md:185 vs SPEC-05:184 vs reference.

RUNNERS.md:185 (rewritten by D27-FIX-08 / SBUG-032) lists the 0x14 tx stage as
   "-> `0x14` active-chain tx layout & spend (`CRED_ANCHOR_MISSING` ...), Witness Profile `W`
       (`CHAIN_TX_CONSTRUCTION`), `min_depth` (`CHAIN_DEPTH_INSUFFICIENT`) ->"
i.e. prev_log_outpoint *spend* before W and min_depth, whereas SPEC-05:184 says layout THEN W BEFORE min_depth
and BEFORE prev_log_outpoint spend (CHAIN_FRAME_INVALID). The reference (_verify_0x14_tx_layout_and_spend) does
layout -> W -> depth -> spend.
Counterexamples (pinned row + ONE altered input so two conditions hold):
  (a) S2 d19-mc5-lay-cp-bad-witness-refuse (W violation) + cp_tx.inputs[0].prev_vout moved off prev_log_outpoint
      -> SPEC-05:184: CHAIN_TX_CONSTRUCTION ; RUNNERS.md:185 literal: CHAIN_FRAME_INVALID
  (b) S2 d11-mut-cp-depth-insufficient (depth 21 < 22) + same input alteration
      -> SPEC-05:184: CHAIN_DEPTH_INSUFFICIENT ; RUNNERS.md:185 literal: CHAIN_FRAME_INVALID
Control for the documented pre-auth/post-auth split (agrees everywhere):
  (c) S2 d19-dec1d-0x0b-log-seal-post-hc-refuse-closed + forged checkpoint signature + journal
      -> issuer/WIRE_SIGNATURE stage precedes the post-auth 0x0b(log_seal) freeze: WIRE_SIGNATURE, ZERO closures.
RESULT: CONFIRMED iff the two normative passages prescribe different first refusals on (a)/(b) (and the
reference follows only one of them).
"""
import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import d2lib  # noqa: E402

R185 = d2lib.text_line("vectors/RUNNERS.md", 185)
d2lib.assert_text("vectors/RUNNERS.md", 185, "`0x14` active-chain tx layout & spend (`CRED_ANCHOR_MISSING` on missing `block_hash`), Witness Profile `W` (`CHAIN_TX_CONSTRUCTION`), `min_depth` (`CHAIN_DEPTH_INSUFFICIENT`)")
d2lib.assert_text("vectors/RUNNERS.md", 185, "`D27-FIX-08` / `SBUG-032`")
d2lib.assert_text("spec/SPEC-05-contracts-and-credentials.md", 184, "THEN **Witness Profile `W`** on the checkpoint tx (`CHAIN_TX_CONSTRUCTION`) BEFORE `min_depth` (`CHAIN_DEPTH_INSUFFICIENT`) and BEFORE `prev_log_outpoint` spend (`CHAIN_FRAME_INVALID`)")


def unspend(c):
    c = copy.deepcopy(c)
    inp = c["inputs"]
    tx = inp["chain"]["txs"][inp["checkpoint_txid"]]
    tx["inputs"][0]["prev_vout"] = int(tx["inputs"][0]["prev_vout"]) + 7  # cp_tx no longer spends prev_log_outpoint
    return c


rows = {
    "a_W_violation_plus_nonspend": ("d19-mc5-lay-cp-bad-witness-refuse", "CHAIN_TX_CONSTRUCTION"),
    "b_depth_short_plus_nonspend": ("d11-mut-cp-depth-insufficient", "CHAIN_DEPTH_INSUFFICIENT"),
}
diverge = 0
for k, (cid, spec05_code) in rows.items():
    base = d2lib.case(2, cid)
    assert d2lib.pinned(base) == ("REFUSE", spec05_code), d2lib.pinned(base)
    got_base = d2lib.run(base)
    got = d2lib.run(unspend(base))
    # sanity: the non-spend alteration alone is a CHAIN_FRAME_INVALID condition (prove it on a clean sibling below)
    runners_literal = ("REFUSE", "CHAIN_FRAME_INVALID")
    spec05 = ("REFUSE", spec05_code)
    print(f"{k}: base={got_base} altered={got} | SPEC-05:184 => {spec05} | RUNNERS.md:185 literal => {runners_literal}")
    if spec05 != runners_literal:
        diverge += 1

# isolate: non-spend alone on an otherwise-clean checkpoint refuses CHAIN_FRAME_INVALID (shows condition 2 is live)
clean = copy.deepcopy(d2lib.case(2, "d11-mut-cp-depth-insufficient"))
clean["inputs"].pop("operator_min_depth", None)
got_clean = d2lib.run(clean)
got_clean_unspent = d2lib.run(unspend(clean))
print(f"isolation: depth-ok base={got_clean} ; depth-ok + nonspend={got_clean_unspent} (expect CHAIN_FRAME_INVALID)")

# (c) pre-auth vs post-auth closure split
fz = copy.deepcopy(d2lib.case(2, "d19-dec1d-0x0b-log-seal-post-hc-refuse-closed"))
s0 = fz["inputs"]["checkpoint"]["signatures"]["sigs"][0]["sig"]
fz["inputs"]["checkpoint"]["signatures"]["sigs"][0]["sig"] = ("0" if s0[0] != "0" else "1") + s0[1:]
fz["inputs"]["journal"] = {"journal_id": "d2" * 32}
fz["inputs"]["expect_closure_written"] = False
got_fz = d2lib.run(fz)
print(f"c_forged_sig_on_frozen_log: got={got_fz} (RUNNERS/SPEC/code all prescribe WIRE_SIGNATURE with zero closures)")
c_ok = tuple(got_fz) == ("REFUSE", "WIRE_SIGNATURE")

# (d) supplementary: RUNNERS.md:185 omits the post-spine custody-chain override stage (SPEC-05:128 6b / :170
# "enforced unconditionally ... whenever log_root_height < h_seg") that the reference evaluates between spine
# induction and the 0x0b(log_seal) freeze; SPEC-05 gives no order between the two -> refusal-code-only ambiguity.
oc = copy.deepcopy(d2lib.case(2, "d26-fix05-pre-hseg-log-explicit-optout-refuse"))
iss = oc["inputs"]["checkpoint"]["payload"]["issuer"]
reg = iss["registration"]
oc["inputs"]["journal"] = {"journal_id": "d2" * 32, "closures": {
    f"log_seal:CRED_ISSUER_CLOSED:{iss['name']}:{reg['txid']}:{reg['vout']}:*": {
        "cause": "CRED_ISSUER_CLOSED", "observed_at": 1795220000, "observed_height": 749260,
        "subject": {"cutoff_height": 749100, "name": iss["name"], "registration": reg, "subject_kind": "log_seal"}}}}
print(f"d_supplementary opt-out custody break (lrh < h_seg <= h_cp) + applicable unbounded freeze: reference {d2lib.run(oc)} "
      "(custody override first; RUNNERS.md:185 lists no such stage; SPEC-05 silent on order vs freeze)")

ref_follows_spec05 = all(
    tuple(d2lib.run(unspend(d2lib.case(2, cid)))) == ("REFUSE", code) for cid, code in rows.values()
)
print(f"reference follows SPEC-05:184 on (a),(b): {ref_follows_spec05}; control (c) ok: {c_ok}; isolation nonspend code: {got_clean_unspent}")
confirmed = diverge == 2 and ref_follows_spec05 and tuple(got_clean_unspent) == ("REFUSE", "CHAIN_FRAME_INVALID")
d2lib.verdict(confirmed, "RUNNERS.md:185 'layout & spend' precedes W/min_depth, contradicting SPEC-05:184 + reference (refusal-code-only divergence, no pinned row)" if confirmed else "no divergence")
