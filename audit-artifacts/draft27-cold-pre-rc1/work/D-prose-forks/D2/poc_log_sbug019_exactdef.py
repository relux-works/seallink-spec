"""D2 PoC (SBUG-019 cross-check): two normative definitions of an "exact" TrustedEpochAnchor match + stale ADR-026.

(B) SPEC-05:162 (new, SBUG-019) defines the exact 6-field TEA identity for historical items
    (cp_txid, checkpoint_state_id, denials_root, checkpoints_root, seq, terminal), whereas SPEC-05:165 step 3 (head /
    direct path) says: stopping at anchor.checkpoint_txid, "On exact anchor match require p.seq == anchor.seq,
    p.terminal == anchor.terminal, p.checkpoints_root == anchor.checkpoints_root, and p.denials_root ==
    anchor.denials_root" -- checkpoint_state_id is not listed. Input: cold head at the exact TEA txid (pinned base
    S2 d25m-j-lc-exhead1-tea2-at-seq2-superfluous-inc12-admit minus journal/hip) with ONLY TEA.checkpoint_state_id
    inconsistent. SPEC-05:165 literal -> ADMIT; SPEC-05:162 6-field identity -> non-exact at seq == anchor.seq ->
    CHAIN_FRAME_INVALID. Reference uses the 6-field identity on BOTH paths.
(C) ADR-026 Decision 5 says same-epoch items "MUST use RFC 9162 inclusion + TEA.checkpoints_root consistency";
    SPEC-05:162 now admits a same-epoch item at cp_item.seq == anchor.seq == anchor_target_cp.seq by direct
    state-id equality WITHOUT checkpoints_proof (pinned S2 d26m-s12f-lt-term-tea-epoch-cp-admit has no
    checkpoints_proof and is ADMIT).
RESULT: CONFIRMED iff (B) the two SPEC-05 readings prescribe different verdicts on the input, or (C) the ADR line
still mandates inclusion for every same-epoch item while a pinned ADMIT row has none.
"""
import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import d2lib  # noqa: E402

L = "spec/SPEC-05-contracts-and-credentials.md"
d2lib.assert_text(L, 162, "the exact 6-field `TrustedEpochAnchor` identity (`cp_txid == anchor.checkpoint_txid`, `checkpoint_state_id == anchor.checkpoint_state_id`, `denials_root == anchor.denials_root`, `checkpoints_root == anchor.checkpoints_root`, `seq == anchor.seq`, `terminal == anchor.terminal`")
d2lib.assert_text(L, 165, "On exact anchor match require `p.seq == anchor.seq`, `p.terminal == anchor.terminal`, `p.checkpoints_root == anchor.checkpoints_root`, and `p.denials_root == anchor.denials_root`, and reject any non-exact head/direct checkpoint on `anchor.log_id` with `p.seq <= anchor.seq`")
ADR = "decisions/ADR-026-0x14-logs-three-mode-fraud-and-transitive-rbf-state-id.md"
d2lib.assert_text(ADR, 35, "while same-epoch items (`cp.log_id == TEA.log_id`) MUST use RFC 9162 inclusion + `TEA.checkpoints_root` consistency")

base = d2lib.case(2, "d25m-j-lc-exhead1-tea2-at-seq2-superfluous-inc12-admit")
cold = copy.deepcopy(base)
del cold["inputs"]["journal"]
del cold["inputs"]["head_inclusion_proof"]
ctrl = d2lib.run(cold)
bad_sid = copy.deepcopy(cold)
bad_sid["inputs"]["trusted_epoch_anchor"]["checkpoint_state_id"] = "ee" * 32
got_b = d2lib.run(bad_sid)
p = bad_sid["inputs"]["checkpoint"]["payload"]
t = bad_sid["inputs"]["trusted_epoch_anchor"]
four_fields_ok = (bad_sid["inputs"]["checkpoint_txid"] == t["checkpoint_txid"] and p["seq"] == t["seq"] and p["terminal"] == t["terminal"]
                  and p["checkpoints_root"] == t["checkpoints_root"] and p["denials_root"] == t["denials_root"])
print(f"(B) control exact TEA head: {ctrl}; TEA.checkpoint_state_id-only inconsistency -> reference {got_b}")
print(f"    SPEC-05:165 listed fields (txid stop + seq/terminal/checkpoints_root/denials_root) all match: {four_fields_ok} => ADMIT under 165; 6-field identity => CHAIN_FRAME_INVALID")
B = ctrl == ("ADMIT", None) and four_fields_ok and tuple(got_b) == ("REFUSE", "CHAIN_FRAME_INVALID")

e = d2lib.case(2, "d26m-s12f-lt-term-tea-epoch-cp-admit")
lc = e["inputs"]["log_ctx"]
same_epoch = lc["checkpoint"]["payload"]["log_id"] == e["inputs"]["trusted_epoch_anchor"]["log_id"]
got_c = d2lib.run(e)
print(f"(C) pinned same-epoch item row: same_epoch={same_epoch}, checkpoints_proof present={'checkpoints_proof' in lc}, verdict={got_c} (pinned {d2lib.pinned(e)})")
C = same_epoch and "checkpoints_proof" not in lc and tuple(got_c) == ("ADMIT", None)
d2lib.verdict(B or C, f"(B) exact-TEA definition differs between SPEC-05:162 and :165 = {B}; (C) ADR-026 Decision 5 stale vs SBUG-019 = {C}")
