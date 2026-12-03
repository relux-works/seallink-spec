#!/usr/bin/env python3
"""CUSTODY-01 — a former guardian captures the ward's origin at emancipation: a guardian-authored `0x13` placed
in the SAME block as the capacity/1 handover is accepted, the emancipated subject cannot cancel it, and after
`D >= 144` blocks the origin is bound to the guardian's own name.

Claim
-----
The automaton is height-granular ("1 -> 2 -> 2b -> 3 -> 4 -> 4b, zero tx_index dependence"): Phase 1 applies the
emancipation handover for height H, Phase 4 then evaluates every 0x13 confirmed at H against "the origin is
autonomous". The lineage ORDER inside the block is ignored. If block H contains, in this order on B_1,
    u_a  guardian self-update carrying `0x13` -> guardian's own name B_2 (guardian supplies the T_offer consent)
    u_b  guardian's handover transfer B_1 -> subject_new_owner_policy K_s        (the cooperative handover)
    u_c  subject's first SIGHASH_ALL self-update under K_s                        (completes State 4)
then Phase 1 makes the origin autonomous at H and Phase 4 accepts u_a although it was authored by the guardian
policy BEFORE the hand-over. Both cancellation channels belong to the attacker: a 0x10 on B_1 is honoured only
"under eff_pol_1" (= the guardian policy that authored T_rebind) and the other channel is `b2_reg` (guardian's).
The subject's own 0x10 under K_s is ignored. Unless disposer+arbiter intercept with a 0x0c inside the window
(24 h when nr.delay_blocks = 144), the origin matures onto the guardian's B_2; the guardian writes
`link.origin`, becomes the "sticky State-4" owner and can veto later recoveries with 0x10 on B_2.
The guardian risks nothing: if u_c lands in a later block the frame is simply rejected and the handover completes
normally. Getting u_c into the same block is easy (hand u_a+u_b to the subject to broadcast together with u_c,
or broadcast them when the subject's wallet/agent reacts to the mempool transfer).

Normative citations (tag v1.0.0-draft.19)
-----------------------------------------
* spec/SPEC-04-origin-and-guardianship.md:195  State 4 requires authenticated subject keys precisely to prevent
                                                "colluding custodians from faking a self-transfer ... to impersonate
                                                the newly adult subject"
* spec/SPEC-04-origin-and-guardianship.md:193  State 4 is "strictly sticky ... across ... 0x13 voluntary rebinds";
                                                same-block lockout is specified only for the guardian's 0x10
* spec/SPEC-04-origin-and-guardianship.md:235  T_rebind is authored under `eff_pol_1` "immediately before T_rebind"
* spec/SPEC-04-origin-and-guardianship.md:239  inert if "the origin is NOT yet autonomous (State 4)"
* spec/SPEC-04-origin-and-guardianship.md:251  0x10 on B_1 only "(under eff_pol_1)" or on b2_reg
* spec/SPEC-04-origin-and-guardianship.md:253-258  per-height phases, Phase 1 (emancipation) before Phase 4 (0x13)
* tools/seallink_verifier.py:6233-6261         Phase 1 sets `is_autonomous` for height H
* tools/seallink_verifier.py:6443-6450         Phase 4 precondition uses the per-height `is_autonomous`
* tools/seallink_verifier.py:5962-5989         `_validate_0x13_onchain`: only checks custody chain + unchanged script
* tools/seallink_verifier.py:6106-6115         B_1-side 0x10 requires `exp_prev_spk_hex = eff_spk_1_hex`
* vectors/security-conformance.json            base: d10-m9-emancipation-same-block-capacity-handover-admit;
                                                d12-h1-post-emancipation-0x13-0x10-cancel-admit shows the intended
                                                same-block case (0x13 authored by the SUBJECT after u_c)

Scenario (base vector: person ward, capacity/1 @749600, name_recovery.delay_blocks = 144)
---------------------------------------------------------------------------------------
Guardian-controlled `id/guardian-b2`: FIRSTUPDATE @749300, T_offer @749400. Block 749600: u_a, u_b, u_c as above.
Guardian's Step-3 activation on B_2 @749745. Tip 750100.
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

BASE_ID = "d10-m9-emancipation-same-block-capacity-handover-admit"
H_HANDOVER = 749600


def h32(label: str) -> str:
    return hashlib.sha256(("custody-00-" + label).encode()).hexdigest()


def spk(pol: dict[str, Any]) -> str:
    return sl.compile_script_policy(pol)[0].hex()


def build(base: dict[str, Any], *, h_13: int, subject_cancels: bool = False) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any], dict[str, Any]]:
    c = copy.deepcopy(base)
    inp = c["inputs"]
    ch, ob = inp["chain"], inp["origin_bundle"]
    op = ob["origin"]["payload"]
    oid = sl.object_id(op)
    b1_id = sl.object_id(ob["name_binding"])
    ups = ch["names"]["id/child-leo"]["updates"]
    u_prev, u_xfer, u_self = ups[1], ups[2], ups[3]   # guardian multisig @749015 | transfer -> K_s @749600 | K_s self-update @749601
    g_pol, ks_pol = u_prev["owner_policy"], u_xfer["owner_policy"]
    assert u_xfer["confirmed_height"] == H_HANDOVER and ks_pol == ob["capacity_record"]["payload"]["subject_new_owner_policy"]

    def blk(h: int) -> str:
        bh = next((k for k, v in ch["blocks"].items() if v == h), None) or h32(f"blk-{h}")
        ch["blocks"][bh] = h
        return bh

    # --- guardian's own name B_2 with a T_offer consent output (prepared in advance) ---
    g2 = {"kind": "key", "pk": sl.compressed_pubkey(sl.deterministic_privkey("custody-00:guardian-b2-key"))}
    g2_spk = bytes.fromhex(spk(g2))
    b2_reg = {"txid": h32("b2-firstupdate"), "vout": 0}
    t_offer, t13 = h32("b2-t-offer"), h32("t-rebind")
    out_plain = sl.encode_name_output("NAME_UPDATE", g2_spk, name=b"id/guardian-b2", value=b"{}").hex()
    ch["names"]["id/guardian-b2"] = {"registration": b2_reg, "updates": [
        {"block_hash": blk(749300), "block_time": 1795220000, "confirmed_height": 749300, "firstupdate_self_funded": True, "op": "NAME_FIRSTUPDATE",
         "output_script_hex": sl.encode_name_output("NAME_FIRSTUPDATE", g2_spk, name=b"id/guardian-b2", rand=b"\x03" * 20, value=b"{}").hex(),
         "owner_policy": g2, "txid": b2_reg["txid"], "vout": 0},
        {"block_hash": blk(749400), "block_time": 1795220000, "confirmed_height": 749400, "op": "NAME_UPDATE", "output_script_hex": out_plain, "owner_policy": g2,
         "version": 0x7100, "prev_input": {"sighash_bytes": [1], "txid": b2_reg["txid"], "vout": 0, "witness_policy": g2}, "txid": t_offer, "vout": 0},
        {"block_hash": blk(749745), "block_time": 1999999950, "confirmed_height": 749745, "op": "NAME_UPDATE",   # Step 3 by the guardian
         "output_script_hex": sl.encode_name_output("NAME_UPDATE", g2_spk, name=b"id/guardian-b2", value=sl.jcs_encode({"link": {"origin": oid}})).hex(),
         "owner_policy": g2, "prev_input": {"sighash_bytes": [1], "txid": t_offer, "vout": 0, "witness_policy": g2}, "txid": h32("b2-step3"), "vout": 0},
    ]}
    ch["txs"][t_offer] = {"confirmed_height": 749400, "block_hash": blk(749400), "block_time": 1795220000, "version": 0x7100,
                          "outputs": {"0": {"script_pubkey_hex": out_plain}, "1": {"script_pubkey_hex": spk(g2), "spent_by_txid": t13}}}
    b2 = {"binding_mode": "voluntary", "consent_outpoint": {"txid": t_offer, "vout": 1}, "delay_blocks": 144, "genesis": op["genesis"],
          "name": "id/guardian-b2", "network": "main", "origin_id": oid, "owner_policy": g2, "registration": b2_reg, "seq": 2,
          "supersedes_binding_id": b1_id, "type": "seallink-name-binding/1"}
    frame = sl.encode_opreturn(0x13, sl.object_id(b2), b2_reg_txid_hex=b2_reg["txid"], b2_reg_vout=0, delay_blocks=144).hex()

    # --- u_a: guardian-authored self-update of the ward's name carrying the 0x13 (value "{}", script unchanged) ---
    bt13 = u_xfer["block_time"] if h_13 == H_HANDOVER else 1999999700
    out13 = sl.encode_name_output("NAME_UPDATE", bytes.fromhex(spk(g_pol)), name=b"id/child-leo", value=b"{}").hex()
    u13 = {"block_hash": blk(h_13), "block_time": bt13, "confirmed_height": h_13, "op": "NAME_UPDATE", "opreturn_hex": frame, "output_script_hex": out13,
           "owner_policy": g_pol, "version": 0x7100,
           "prev_input": {"sighash_bytes": [1], "txid": u_prev["txid"], "vout": u_prev["vout"], "witness_policy": g_pol}, "txid": t13, "vout": 0}
    ch["txs"][t13] = {"confirmed_height": h_13, "block_hash": blk(h_13), "block_time": bt13, "version": 0x7100,
                      "inputs": [rm.make_policy_input(u_prev["txid"], u_prev["vout"], g_pol), rm.make_policy_input(t_offer, 1, g2)],
                      "outputs": {"0": {"script_pubkey_hex": out13}, "1": {"script_pubkey_hex": frame, "value_sat": 0}}}
    # --- u_b: the handover transfer now spends u_a's name output; u_c: subject self-update in the SAME block as u_b ---
    u_xfer["prev_input"] = {"sighash_bytes": [1], "txid": t13, "vout": 0, "witness_policy": g_pol}
    u_self.update({"confirmed_height": u_xfer["confirmed_height"], "block_hash": u_xfer["block_hash"], "block_time": u_xfer["block_time"]})
    ups.insert(2, u13)
    if subject_cancels:   # the emancipated subject tries the documented veto: owner-authored SIGHASH_ALL 0x10(cand_id) on B_1
        prev = ups[-1]
        ups.append({"block_hash": blk(749610), "block_time": 1999999910, "confirmed_height": 749610, "op": "NAME_UPDATE",
                    "opreturn_hex": sl.encode_opreturn(0x10, sl.object_id(b2)).hex(), "output_script_hex": prev["output_script_hex"], "owner_policy": ks_pol,
                    "prev_input": {"sighash_bytes": [1], "txid": prev["txid"], "vout": prev["vout"], "witness_policy": ks_pol}, "txid": h32("subject-0x10"), "vout": 0})
    ob["voluntary_rebind_bindings"] = [b2]
    return inp, ob, g2, ks_pol


def run(inp: dict[str, Any], ob: dict[str, Any], g2: dict[str, Any] | None, ks: dict[str, Any], *, at_height: int | None = None) -> Any:
    v = sv.Tier1Verifier(trusted_origin_issuer_pins=inp["trusted_origin_issuer_pins"])
    st, err = v.verify_origin_and_status(ob, sv.ChainView(inp["chain"]), at_height=at_height, at_time=(1999999990 if at_height is not None else None))
    if err is not None:
        return err
    eff = st["effective_binding"]["owner_policy"]
    who = "GUARDIAN key" if (g2 is not None and eff == g2) else ("subject K_s" if eff == ks else "other")
    return {"verdict": "ADMIT_" + st["capacity"].upper(), "active_binding": st["binding"]["name"], "effective_owner": who,
            "rebind_events": [e["outcome"] for e in st.get("voluntary_rebind_events", [])]}


def main() -> int:
    cases = {c["id"]: c for c in json.load(open(REPO / "vectors" / "security-conformance.json"))["cases"]}
    base = cases[BASE_ID]
    ks0 = base["inputs"]["chain"]["names"]["id/child-leo"]["updates"][2]["owner_policy"]
    r_base = run(base["inputs"], base["inputs"]["origin_bundle"], None, ks0)
    print("published handover vector (no 0x13)                          :", r_base)
    r_before = run(*build(base, h_13=H_HANDOVER - 1))
    print("guardian 0x13 one block BEFORE the handover block (@749599)  :", r_before)
    atk = build(base, h_13=H_HANDOVER)
    r_same = run(*atk)
    print("guardian 0x13 INSIDE the handover block (@749600, before u_b):", r_same)
    r_cancel = run(*build(base, h_13=H_HANDOVER, subject_cancels=True))
    print("  + subject's own 0x10(cand_id) on B_1 under K_s @749610     :", r_cancel)
    sweep = {ah: run(*atk, at_height=ah) for ah in (749599, 749600, 749743, 749744, 749745)}
    print("  at_height sweep of the attack chain                        :", sweep)

    captured = {"verdict": "ADMIT_AUTONOMOUS", "active_binding": "id/guardian-b2", "effective_owner": "GUARDIAN key", "rebind_events": ["promoted"]}
    ok = (
        isinstance(r_base, dict) and r_base["active_binding"] == "id/child-leo" and r_base["effective_owner"] == "subject K_s"
        and isinstance(r_before, dict) and r_before["active_binding"] == "id/child-leo" and r_before["rebind_events"] == ["rejected"]
        and r_same == captured and r_cancel == captured
        and sweep[749600] == "RECOVERY_FORBIDDEN" and sweep[749743] == "RECOVERY_FORBIDDEN" and sweep[749745] == captured
    )
    print()
    if ok:
        print("CONFIRMED: a guardian-authored 0x13 confirmed in the same block as the capacity/1 handover is accepted (State 4 tested per height, not per lineage position); the subject's 0x10 is ignored and after 144 blocks the origin is ADMIT_AUTONOMOUS on the guardian's id/guardian-b2 under the guardian's key")
        return 0
    print("NOT REPRODUCED: see output")
    return 1


if __name__ == "__main__":
    sys.exit(main())
