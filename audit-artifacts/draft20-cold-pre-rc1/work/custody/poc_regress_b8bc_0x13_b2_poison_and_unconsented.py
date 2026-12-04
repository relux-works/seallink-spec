#!/usr/bin/env python3
"""Draft.19 B-8(b) and B-8(c) regression ports to v1.0.0-draft.20 (custody slice; B-8(c) = finding CUSTODY-02).

B-8(b)  B_2-side poison AFTER the 0x13 was already cancelled (0x10) or intercepted (0x0c) must not brick B_1 / the rescue.
        draft.20 claim (D20-FIX-02, SPEC-04 §6.1 item 2): "MUST NOT eagerly scan b2_reg past min(deadline - 1, cancel_height)
        ... post-cancel B_2 corruption or truncation NEVER bricks B_1".
B-8(c)  An UNCONSENTED 0x13 (no T_offer input) written by whoever can author one owner-authored update on B_1 of an
        autonomous origin (e.g. the thief of the hot owner key), naming a registration whose lineage the verifier sees as
        truncated. SPEC-04 §6.1 item 1 orders: B_1-only checks -> existence / truncation of tx13, b2_reg, offer_tx
        ("truncated b2_reg history MUST fail closed ORIGIN_STATUS_INCOMPLETE") -> inertness filter (which includes
        "tx13 does NOT spend EXACTLY ONE qualifying consent_utxo -> inert"). So the consent check runs AFTER the truncation
        check.  (With the reference adapter, ANY lineage with one non-canonical DROP-run update is "truncated", see
        poc_regress_b8a_state3_guardian_one_update.py; the attacker can make his own registration truncated.)

Fixtures: published vectors d11-0x13-phase4b-same-block-0x10-cancel-on-b2-admit (0x13 at 749600 cancelled by a same-block
0x10 on b2) and d11-0x13-0x0c-intercept-phase3-wins-no-burn (0x13 at 749600 intercepted by a disposer+arbiter 0x0c at 749620,
promoted at 749764 -> id/alice-rec), mutated in memory; real Tier1Verifier (origin_status runner).
"""
from __future__ import annotations

import copy

import _custody_lib as L

sl, sv, REPO = L.sl, L.sv, L.REPO
ok = True


def check(cond: bool, msg: str) -> None:
    global ok
    print(("  [ok]   " if cond else "  [FAIL] ") + msg)
    ok = ok and bool(cond)


def run(inp, chain, **kw):
    st, err = L.run_origin(inp, chain=chain, **kw)
    rb = [e.get("outcome") for e in (st or {}).get("voluntary_rebind_events", [])]
    rc = [e.get("outcome") for e in (st or {}).get("recovery_events", [])]
    return L.verdict(st, err) + f" rebind={rb} recovery={rc}", err, st


def truncate(ch, name, h):
    rec = ch["names"][name]
    rec["updates"] = [u for u in rec["updates"] if int(u["confirmed_height"]) < h]
    rec["history_truncated"] = True
    rec["first_error_height"] = h


# ------------------------------------------------------------------------------------------------ B-8(b)
print("B-8(b): B_2 poison after a same-block 0x10 cancel (vector d11-0x13-phase4b-same-block-0x10-cancel-on-b2-admit)")
cb = L.load_case("d11-0x13-phase4b-same-block-0x10-cancel-on-b2-admit")
inp_b, ch_b = cb["inputs"], cb["inputs"]["chain"]
v0, e0, _ = run(inp_b, ch_b)
print("    published                                   :", v0)
res_b = {}
for lbl, mut in [
    ("b2 truncated at 749610 (10 blocks after cancel)", lambda ch: truncate(ch, "id/alice-v2", 749610)),
    ("b2 0x15 forward-only frame at 749610", lambda ch: L.append_update(ch, "id/alice-v2", 749610,
                                                                        opreturn_hex=(b"\x6a\x05SLNK\x15\x02\x01\x00").hex())),
    ("b2 truncated at 749743 (deadline - 1)", lambda ch: truncate(ch, "id/alice-v2", 749743)),
]:
    ch = copy.deepcopy(ch_b)
    mut(ch)
    v, e, st = run(inp_b, ch)
    res_b[lbl] = (v, e, st)
    print(f"    {lbl:44s}: {v}")
check(e0 is None and all(e is None and st["binding"]["name"] == "id/alice-v1" for v, e, st in res_b.values()),
      "B-8(b) cancel variant: post-cancel B_2 poison no longer bricks B_1 (ADMIT id/alice-v1, cancelled_restored)")

print("\nB-8(b): B_2 poison after a 0x0c intercept (vector d11-0x13-0x0c-intercept-phase3-wins-no-burn)")
ci = L.load_case("d11-0x13-0x0c-intercept-phase3-wins-no-burn")
inp_i, ch_i = ci["inputs"], ci["inputs"]["chain"]
v1, e1, _ = run(inp_i, ch_i)
print("    published                                   :", v1)
res_i = {}
for lbl, h in [("b2 truncated at 749630 (10 blocks after intercept)", 749630), ("b2 truncated at 749743 (0x13 deadline - 1)", 749743)]:
    ch = copy.deepcopy(ch_i)
    truncate(ch, "id/alice-v2", h)
    v, e, st = run(inp_i, ch)
    res_i[lbl] = (v, e, st)
    print(f"    {lbl:44s}: {v}")
check(e1 is None and all(e is None and st["binding"]["name"] == "id/alice-rec" for v, e, st in res_i.values()),
      "B-8(b) intercept variant: post-intercept B_2 poison no longer blocks the 0x0c rescue (ADMIT id/alice-rec)")

# ------------------------------------------------------------------------------------------------ B-8(c)
print("\nB-8(c): unconsented 0x13 naming a truncated registration, then a valid disposer+arbiter 0x0c rescue")
ch_c = copy.deepcopy(ch_i)
# attacker-controlled (or stranger) registration whose lineage the verifier sees as truncated before h_13
pol_s = {"kind": "key", "pk": L.kp("stranger")["comp"]}
L.add_name(ch_c, "id/stranger-x", pol_s, {}, 749300)
L.append_update(ch_c, "id/stranger-x", 749310, value={})
truncate(ch_c, "id/stranger-x", 749320)                     # e.g. one non-canonical DROP-run update at 749320
stranger_fu = ch_c["names"]["id/stranger-x"]["registration"]["txid"]
# rewrite the 0x13 at 749600 on B_1: new target = stranger registration, NO consent input (T_offer) at all
u13 = next(u for u in ch_c["names"]["id/alice-v1"]["updates"] if int(u["confirmed_height"]) == 749600)
tx13 = ch_c["txs"][u13["txid"]]
old = sl.decode_opreturn(bytes.fromhex(u13["opreturn_hex"]))
new_frame = L.frame_0x13(L.h32("unknown-cand"), stranger_fu, 0, int(old.get("delay_blocks", 144)))
u13["opreturn_hex"] = new_frame
for o in tx13["outputs"].values():
    if o.get("script_pubkey_hex", "").startswith("6a05534c4e4b13"):
        o["script_pubkey_hex"] = new_frame
consent = [i for i in tx13["inputs"] if i["prev_txid"] != u13["prev_input"]["txid"] and ch_c["txs"].get(i["prev_txid"], {}).get("confirmed_height", 0) > 749000]
tx13["inputs"] = [i for i in tx13["inputs"] if i not in consent]
for i in consent:
    ch_c["txs"][i["prev_txid"]]["outputs"][str(i["prev_vout"])].pop("spent_by_txid", None)
print(f"    removed consent input(s) {[(i['prev_txid'][:12], i['prev_vout']) for i in consent]}; frame now names {stranger_fu[:12]}:0")
rows_c = {}
for lbl, kw in [("at_height 749599 (before the frame)", {"at_height": 749599}), ("at_height 749600 (frame block)", {"at_height": 749600}),
                ("at_height 749764 (0x0c rescue maturity)", {"at_height": 749764}), ("live tip 749900", {})]:
    v, e, st = run(inp_i, ch_c, **kw)
    rows_c[lbl] = (v, e)
    print(f"    {lbl:44s}: {v}")
ctrl = copy.deepcopy(ch_c)
ctrl["names"]["id/stranger-x"]["history_truncated"] = False
ctrl["names"]["id/stranger-x"].pop("first_error_height", None)
vctl, ectl, stctl = run(inp_i, ctrl)
print(f"    control: same unconsented frame, stranger lineage complete: {vctl}")
check(ectl is None and stctl["binding"]["name"] == "id/alice-rec", "control: with a complete target lineage the unconsented 0x13 is inert and the rescue promotes")
still_open_c = rows_c["at_height 749599 (before the frame)"][1] is None and all(
    e == "ORIGIN_STATUS_INCOMPLETE" for k, (v, e) in rows_c.items() if k != "at_height 749599 (before the frame)")
check(still_open_c, "B-8(c): ONE unconsented 0x13 naming a truncated lineage still makes the origin ORIGIN_STATUS_INCOMPLETE from h_13 on, "
                    "and the valid 0x0c rescue never takes effect")

print()
b_fixed = all(e is None for _, e, _ in res_b.values()) and all(e is None for _, e, _ in res_i.values())
if ok and b_fixed and still_open_c:
    L.finish(True, "B-8(b) is FIXED on draft.20 (post-cancel / post-intercept B_2 poison admits), but B-8(c) is STILL OPEN: one unconsented "
                   "0x13 by the B_1 key holder naming a truncated registration fails closed before the consent check and permanently "
                   "blocks the disposer+arbiter rescue (ORIGIN_STATUS_INCOMPLETE).")
L.finish(False, "see [FAIL] lines above")
