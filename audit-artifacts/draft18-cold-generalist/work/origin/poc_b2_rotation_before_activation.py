#!/usr/bin/env python3
"""PoC: rotating B_2's key after 0x13 maturity but before Step-3 activation permanently invalidates the origin in the reference.

SPEC-04 §6.1 Step 1: B_2 must be "invariant in `B_2.owner_policy` across the ENTIRE interval `[h_offer, h_13 + D]`".
Step 3: "`awaiting_activation` clears strictly on-chain upon a confirmed owner-authored (`SIGHASH_ALL`) `OP_NAME_UPDATE` on `b2_reg` at
`h_act >= h_13 + D` ... writing `link.origin = origin_id`"; live admission requires "`b2_reg` MUST continue writer-verified / non-expired
through `eval_h` (updating `effective_binding.owner_policy` to the current writer-verified policy on `B_2`)".
Nothing requires activation under the *original* B_2 policy or forbids an owner-authored rotation in (h_13 + D, h_act).
Reference: _check_b2_step3_activated (seallink_verifier.py:4597-4599) and _check_b2_step3_activated_onchain (:4632-4638) demand the
original policy on every update until activation -> ORIGIN_BINDING_INVALID, permanently (the rotation stays in history); under
name_recovery.mode = "none" the identity is lost.

Run from repo root: python3 audit-artifacts/draft18-cold-generalist/work/origin/poc_b2_rotation_before_activation.py
"""
from __future__ import annotations

import copy
import sys
from pathlib import Path

sys.path.insert(0, "tools")
import build_draft11_suite as bd11  # noqa: E402
import build_refusal_matrix as rm  # noqa: E402
import build_security_suite as bss  # noqa: E402
import seallink_ref as sl  # noqa: E402

H = rm._h32
spec04 = Path("spec/SPEC-04-origin-and-guardianship.md").read_text(encoding="utf-8")
for q in ["invariant in `B_2.owner_policy` across the ENTIRE interval **`[h_offer, h_13 + D]`**",
          "`awaiting_activation` clears strictly on-chain upon a confirmed owner-authored (`SIGHASH_ALL`) `OP_NAME_UPDATE` on `b2_reg` at `h_act >= h_13 + D`",
          "updating `effective_binding.owner_policy` to the current writer-verified policy on `B_2`"]:
    assert q in spec04, q
    print("[spec] found:", q)


def run(inp: dict) -> tuple:
    i2 = copy.deepcopy(inp)
    rm.normalize_chain_fixture(i2["chain"], wire_context=i2, upgrade_witness_w=True, strip_bare_opreturn=True)
    return bss.execute_security_case({"runner": "origin_status", "inputs": i2})


def app(ups: list, txid: str, h: int, newpol: dict, val: bytes) -> None:
    prev = ups[-1]
    ups.append({"confirmed_height": h, "op": "NAME_UPDATE",
                "output_script_hex": sl.encode_name_output("NAME_UPDATE", bytes.fromhex(rm._spk_hex(newpol)), name=b"id/alice-v2", value=val).hex(),
                "owner_policy": newpol, "prev_input": {"sighash_bytes": [1], "txid": prev["txid"], "vout": prev["vout"],
                                                       "witness_policy": prev["owner_policy"]}, "txid": txid, "vout": 0})


res = {}
for mode in ("none", "dual_party_delayed"):
    fx = bd11._build_autonomous_origin_rebind_fixture("poc-b2rot-" + mode, recovery_mode=mode, delay_blocks=144, h_offer=749500,
                                                       h_13=749600, h_act=None, tip_h=749900)   # matures at 749744, not yet activated
    base = {"chain": fx["chain"], "origin_bundle": fx["origin_bundle"], "trusted_origin_issuer_pins": fx["trusted_origin_issuer_pins"]}
    oid = sl.object_id(fx["origin_bundle"]["origin"]["payload"])
    b2pol = base["chain"]["names"]["id/alice-v2"]["updates"][-1]["owner_policy"]
    k2 = {"kind": "key", "pk": bss._kp("poc-b2rot-k2-" + mode)["comp"]}
    act_val = sl.jcs_encode({"link": {"origin": oid}})
    b = copy.deepcopy(base)
    app(b["chain"]["names"]["id/alice-v2"]["updates"], H("poc-b2rot-act-" + mode), 749760, b2pol, act_val)
    res[(mode, "orig")] = run(b)
    b = copy.deepcopy(base)
    u = b["chain"]["names"]["id/alice-v2"]["updates"]
    app(u, H("poc-b2rot-rot-" + mode), 749750, k2, b"{}")            # owner-authored rotation AFTER h_13 + D = 749744
    app(u, H("poc-b2rot-actk2-" + mode), 749760, k2, act_val)        # owner-authored SIGHASH_ALL activation by the current owner
    res[(mode, "rotated")] = run(b)
    b = copy.deepcopy(base)
    u = b["chain"]["names"]["id/alice-v2"]["updates"]
    app(u, H("poc-b2rot-act2-" + mode), 749760, b2pol, act_val)
    app(u, H("poc-b2rot-rot2-" + mode), 749770, k2, act_val)
    app(u, H("poc-b2rot-self2-" + mode), 749780, k2, act_val)
    res[(mode, "rotate_after")] = run(b)
    print(f"[ref] mode={mode}: activate under original key @749760 -> {res[(mode, 'orig')]}; rotate @749750 then activate under new key "
          f"@749760 -> {res[(mode, 'rotated')]}; activate @749760 then rotate @749770 -> {res[(mode, 'rotate_after')]}")

ok = all(res[(m, "orig")] == ("ADMIT_AUTONOMOUS", None) and res[(m, "rotated")] == ("REFUSE", "ORIGIN_BINDING_INVALID")
         and res[(m, "rotate_after")] == ("ADMIT_AUTONOMOUS", None) for m in ("none", "dual_party_delayed"))
if ok:
    print("CONFIRMED: an owner-authored B_2 key rotation after h_13+D but before Step-3 activation makes the origin ORIGIN_BINDING_INVALID "
          "permanently (identity lost under mode 'none'), although the prose limits B_2 owner-policy invariance to [h_offer, h_13+D]")
    sys.exit(0)
print("NOT REPRODUCED")
sys.exit(1)
