"""D2 PoC (SBUG-034): "fresh (non-cached-terminal)" iat < boundary_header_time -> INVOKE_REPLAY, with Step 5.6
unsettled-UNCERTAIN lookup and cached terminal receipt replay preceding the cutoff (SPEC-06:146, :216).

Base row: S3 d19-dec8a-recovery-cutoff-iat-below-refuse (journal = [recovery(boundary_header_time=B)], invocation
iat = B-1 -> pinned INVOKE_REPLAY). Counterexamples (in memory): the SAME invocation was admitted and settled
(executed, receipt persisted) BEFORE the recovery entry, so it is a cached-terminal re-presentation with iat < B.
Text: cached receipt (iii) precedes cutoff (iv) -> ADMIT (cached). Control: reservation left unsettled before recovery
-> burned into terminal_invocations without receipt -> INVOKE_REPLAY.
Also checks the code order of the cutoff in verify_session_open (step 2, before nonce replay) and
verify_owner_command (step (7)) by source inspection.
"""
import copy
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import d2lib  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402
import build_security_suite as bss  # noqa: E402

S6 = "spec/SPEC-06-grants-and-delegation.md"
d2lib.assert_text(S6, 146, "**strictly AFTER cached-receipt lookup**, (iv) enforce the attended-recovery epoch cutoff")
d2lib.assert_text(S6, 216, "Any **fresh (non-cached-terminal)** `seallink-invocation/1`, `seallink-session-open/1`, or `seallink-owner-command/1` with **`iat < boundary_header_time`** MUST refuse **`INVOKE_REPLAY`**")
d2lib.assert_text(S6, 181, "`recovery_epoch_cutoff` (`iat < boundary_header_time -> INVOKE_REPLAY`)")

c = d2lib.case(3, "d19-dec8a-recovery-cutoff-iat-below-refuse")
assert d2lib.pinned(c) == ("REFUSE", "INVOKE_REPLAY")
print("base pinned", d2lib.pinned(c), "got", d2lib.run(c))
inp = c["inputs"]
v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=bss.GENESIS_MAIN, enforce_schemas=True, require_jsonschema=True)
rec_entry = copy.deepcopy(inp["journal"]["initial_entries"][0])
B = rec_entry["body"]["boundary_header_time"]
inv = inp["invocation"]
assert inv["payload"]["iat"] < B


def build(settle: bool):
    seed = copy.deepcopy(inp["journal"])
    seed["initial_entries"] = []
    j = sv.FencedJournal.from_dict(seed, default_chain_scope=(v.pinned_network, v.pinned_genesis), enabled_modules=v.enabled_modules)
    ch = sv.ChainView(inp["chain"])
    p1 = v.admit_and_reserve(inv, inp["bundle"], ch, j, inp["executor_cfg"], actual_message_meta=inp.get("actual_message_meta"))
    assert p1.verdict == "ADMIT", (p1.verdict, p1.refusal_code)
    inv_id = p1.details["invocation_id"]
    res = j.unsettled_reservations[inv_id]
    if settle:
        receipt = {"payload": {"type": "seallink-receipt/1", "invocation_id": inv_id, "outcome": "executed", "poc": "d2"}, "signatures": {}}
        rsha = sl.content_addr(receipt)
        j.receipt_store[rsha] = receipt  # receipt-first persistence
        lines = [{**{k: ln[k] for k in ln if k != "amount"}, "settled": ln["amount"], "released": "0"} for ln in res["reservations"]]
        j.append("settlement", {"grant_id": res["grant_id"], "invocation_id": inv_id, "outcome": "executed",
                                "receipt_sha256": rsha, "recorded_at": res["recorded_at"], "settlements": lines})
        assert inv_id in j.receipts
    # replay-equivalent recovery entry (same body as the pinned seed; header proof is replay-trusted as in JournalSeed)
    j.append("recovery", rec_entry["body"], check_external_witness=False)
    assert j.recovery_boundary_header_time == B and j.recovery_boundary_cleared
    r = v.admit_and_reserve(inv, inp["bundle"], ch, j, inp["executor_cfg"], actual_message_meta=inp.get("actual_message_meta"))
    return (r.verdict, r.refusal_code, bool(r.details.get("cached_receipt")))


got_cached = build(settle=True)
got_burned = build(settle=False)
print("cached-terminal re-presentation (iat < B): text ADMIT(cached), reference", got_cached)
print("control: unsettled-before-recovery (burned) re-presentation: text INVOKE_REPLAY, reference", got_burned)

src = open(os.path.join(d2lib.WT, "tools", "seallink_verifier.py"), encoding="utf-8").read()
so = src[src.index("    def verify_session_open("):]
so = so[: so.index("\n    def ", 10)]
i_cut, i_nonce = so.index("recovery_boundary_header_time"), so.index("(grant_id, sp[\"nonce\"]) in journal.nonces")
i_win = so.index("sp[\"iat\"] > decision_now")
oc = src[src.index("    def verify_owner_command("):]
oc = oc[: oc.index("\n    def ", 10)]
oc_cut, oc_nonce, oc_win = oc.index("recovery_boundary_header_time"), oc.index("(\"owner-command\", p[\"nonce\"]) in journal.nonces"), oc.index("INVOKE_TIME_INVALID")
print("session_open order: cutoff < window < nonce:", i_cut < i_win < i_nonce, "| owner_command order: nonce < cutoff < window:", oc_nonce < oc_cut < oc_win)
consistent = (got_cached == ("ADMIT", None, True) and got_burned[:2] == ("REFUSE", "INVOKE_REPLAY")
              and i_cut < i_win < i_nonce and oc_nonce < oc_cut < oc_win)
d2lib.verdict(not consistent, "reference order matches SPEC-06:146/216 (cached terminal replay before cutoff; session-open/owner-command cutoff placement)" if consistent else "divergence found")
