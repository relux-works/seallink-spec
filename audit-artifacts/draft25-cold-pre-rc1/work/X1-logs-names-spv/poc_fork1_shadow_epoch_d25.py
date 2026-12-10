#!/usr/bin/env python3
"""X1 re-test of draft.24 C-01 (FORK #1 shadow pre-TEA epoch) against draft.25, with the new
`log_ctx.predecessor_terminal_denials_root` supplied (genuine value) so the attack is not refused for a missing field.

Lineage L0 -> L1(3 cps) -> L2 -> L3; TEA = L3 seq 1 (ancestor_log_ids [L0,L1,L2]); head = L3 seq 2.
Attack: holder of only the current link.<role> key mints G' -> S1 -> S2 and commits in S2 a seq-2 checkpoint claiming
log_id = L1 (genuine pre-TEA ancestor) with genesis_seal_outpoint G'.
Expected (draft.25 text SPEC-05:155(ii)): REFUSE (log_id recompute pins genesis).  Also run with D25-FIX-04's recompute
neutralized (x1mut f04_no_log_id_recompute_pre_tea) to show the attack is exactly what the fix blocks.
RESULT CONFIRMED  = shadow still ADMITs on draft.25 (C-01 open)
RESULT NOT-CONFIRMED = draft.25 refuses the shadow while the genuine pre-TEA item ADMITs (C-01 fixed)
Usage: python -P -s poc_fork1_shadow_epoch_d25.py [checkout] [--mutant]
"""
from __future__ import annotations

import copy
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
args = [a for a in sys.argv[1:] if not a.startswith("--")]
REPO = args[0] if args else "/home/agent/seallink-spec-d25-cold-1fd89b-x1"
MUT = "--mutant" in sys.argv
import x1lib as X  # noqa: E402
import x1mut  # noqa: E402

X.init(REPO, x1mut.MUTANTS["f04_no_log_id_recompute_pre_tea"]["patches"] if MUT else None)
os.environ["X1_REPO"] = REPO
sys.argv = [sys.argv[0]]
sys.path.insert(0, os.path.join(HERE, "d24_rerun", "C"))
import c24lib as L  # noqa: E402

sl = L.sl


def scenario(role: str) -> dict:
    import poc_pre_tea_shadow_epoch as P  # noqa: E402  (draft.24 builder, reused verbatim)
    holder: dict = {}
    mk_item = L.mk_notary_act if role == "notary" else P.mk_release
    runner = "notary_act" if role == "notary" else "release"
    item_key = "notary" if role == "notary" else "release"
    dk = "act" if role == "notary" else "rel"
    module = "core" if role == "notary" else "artifact-notarization"

    def items(ei, s, lid, pin, sk, ch):
        if ei == 1 and s == 2:
            env = mk_item(lid, pin, sk, f"x1-shadow-genuine-{role}", ch)
            holder["genuine"] = env
            return [env]
        return []

    lin = L.build_lineage(f"x1-shadow-{role}", [1, 3, 1, 2], role=role, items=items)
    ch = lin["chain"]
    e0, e1, e2, e3 = lin["epochs"]
    L1 = e1["log_id"]
    tea = L.tea_for(lin, 3, 0)
    head_env, head_tx = e3["cps"][1], e3["txs"][1]
    h_head = e3["hs"][1]
    out = {}
    # genuine L1 seq-2 item through branch (ii) with the genuine predecessor_terminal_denials_root (L0 terminal dr)
    g = holder["genuine"]
    _, _, gpf = e1["items"][sl.object_id(g["payload"])]
    lctx_g = {"batch_proof": gpf, "checkpoint": e1["cps"][1], "checkpoint_txid": e1["txs"][1],
              "head_checkpoint": head_env, "head_checkpoint_txid": head_tx,
              "predecessor_terminal_denials_root": e1["pred_dr"],
              "smt_proof": sl.smt_prove({}, f"{dk}:{sl.object_id(g['payload'])}|*")}
    out["genuine_L1_seq2_with_pred_dr"] = L.run(L.mk_case(f"x1-g-{role}", runner, {"chain": copy.deepcopy(ch), item_key: g, "log_ctx": lctx_g, "trusted_epoch_anchor": tea}, module=module))
    # shadow: re-use the draft.24 shadow builder by monkeypatching the module globals it closes over
    c = copy.deepcopy(ch)
    thief_k = L._kp(f"x1-shadow-thief-{role}")
    t_pol = {"kind": "key", "pk": thief_k["comp"]}
    t_spk = L._spk_hex(t_pol)
    g_tx, s1_tx, s2_tx = (L._h32(f"x1-shadow-{role}-{x}") for x in ("G", "S1", "S2"))
    sh_act = mk_item(L1, lin["iss_role_pin"], lin["iss_role"]["sk"], f"x1-shadow-secret-{role}", c)
    leaf = sl.log_entry_digest(0x01, sl.content_addr(sh_act))
    b_root, b_pfs = sl.build_log_batch_root([leaf])
    g_op = {"txid": g_tx, "vout": 0}
    p = {"batch_count": 1, "batch_root": b_root, "checkpoints_root": sl.ckpt_leaf(1, L._h32("junk-sid")).hex(),
         "cumulative_entries_count": 2, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": L.GENESIS_MAIN,
         "genesis_seal_outpoint": g_op, "issuer": lin["iss_role_pin"], "log_id": L1, "network": "main",
         "next_log_policy": t_pol, "next_log_vout": 1, "predecessor_log_id": e0["log_id"],
         "prev_log_outpoint": {"txid": s1_tx, "vout": 1}, "prev_checkpoint_id": L._h32("junk-sid"),
         "role": role, "seq": 2, "terminal": False, "type": "seallink-log-checkpoint/1"}
    env = sl.sign_envelope(p, [lin["iss_role"]["sk"]])
    c["txs"][g_tx] = {"confirmed_height": h_head - 12, "outputs": {"0": {"script_pubkey_hex": t_spk, "value_sat": 5000, "spent_by_txid": s1_tx}}}
    c["txs"][s1_tx] = {"confirmed_height": h_head - 9, "inputs": [L.rm.make_policy_input(g_tx, 0, t_pol)],
                       "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x14, L._h32("x1-junk")).hex(), "value_sat": 0},
                                   "1": {"script_pubkey_hex": t_spk, "value_sat": 4000, "spent_by_txid": s2_tx}}}
    c["txs"][s2_tx] = {"confirmed_height": h_head - 6, "inputs": [L.rm.make_policy_input(s1_tx, 1, t_pol)],
                       "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x14, sl.content_addr(env)).hex(), "value_sat": 0},
                                   "1": {"script_pubkey_hex": t_spk, "value_sat": 3000}}}
    import build_draft22_suite as bd22
    bd22._populate_blocks(c)
    lctx = {"batch_proof": b_pfs[leaf], "checkpoint": env, "checkpoint_txid": s2_tx, "head_checkpoint": head_env,
            "head_checkpoint_txid": head_tx, "predecessor_terminal_denials_root": e1["pred_dr"],
            "smt_proof": sl.smt_prove({}, f"{dk}:{sl.object_id(sh_act['payload'])}|*")}
    out["shadow_L1_seq2_with_genuine_pred_dr"] = L.run(L.mk_case(f"x1-s-{role}", runner, {"chain": c, item_key: sh_act, "log_ctx": lctx, "trusted_epoch_anchor": tea}, module=module))
    lctx_n = dict(lctx)
    lctx_n.pop("predecessor_terminal_denials_root")
    out["shadow_L1_seq2_no_pred_dr"] = L.run(L.mk_case(f"x1-s2-{role}", runner, {"chain": c, item_key: sh_act, "log_ctx": lctx_n, "trusted_epoch_anchor": tea}, module=module))
    return out


def main() -> int:
    print(f"reference: {'MUTANT f04_no_log_id_recompute_pre_tea' if MUT else 'draft.25 as tagged'}")
    res = {}
    for role in ("notary", "release"):
        for k, v in scenario(role).items():
            res[(role, k)] = v
            print(f"  [{role:7s}] {k:40s} -> {v}")
    shadow_admits = any(v == ("ADMIT", None) and "shadow" in k for (r, k), v in res.items())
    genuine_ok = all(v == ("ADMIT", None) for (r, k), v in res.items() if k.startswith("genuine"))
    if not MUT:
        sub = subprocess.run([sys.executable, "-P", "-s", os.path.abspath(__file__), REPO, "--mutant"], capture_output=True, text=True, timeout=900)
        print("  --- same scenarios with D25-FIX-04 log_id recompute neutralized ---")
        print("\n".join("  " + l for l in sub.stdout.strip().splitlines() if "->" in l))
    if MUT:
        print("RESULT: " + ("CONFIRMED" if shadow_admits else "NOT-CONFIRMED") + " (mutant run)")
        return 0 if shadow_admits else 1
    if shadow_admits:
        print("RESULT: CONFIRMED draft.25 still ADMITs a shadow pre-TEA epoch (C-01 open)")
        return 0
    print(f"RESULT: NOT-CONFIRMED draft.25 refuses the seq-2 shadow epoch (genuine pre-TEA item admits={genuine_ok}); C-01 fixed")
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except SystemExit:
        raise
    except Exception as e:  # noqa: BLE001
        import traceback
        traceback.print_exc()
        print(f"RESULT: NOT-CONFIRMED error {type(e).__name__}: {e}")
        sys.exit(2)
