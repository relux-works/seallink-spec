#!/usr/bin/env python3
"""C-01 PoC: D24-FIX-02 pre-TEA ancestor-epoch path admits a SHADOW epoch at seq >= 2.

SPEC-05:155 (ii): an item in an earlier pre-TEA epoch is "authenticated via its own confirmed 0x14 spine back to
cp_item.genesis_seal_outpoint (cryptographically pinned by cp_item.log_id) at h_item <= h_head + valid link.<role>
signature at h_item + freeze/fraud checks".  For a successor epoch (predecessor_log_id present) at seq >= 2 the
checkpoint carries no predecessor_terminal_denials_root, so log_id cannot be recomputed and the reference skips the
recomputation (seallink_verifier.py `skip_log_id_recompute = True`).  Nothing then binds genesis_seal_outpoint to
log_id: a holder of the CURRENT link.notary key (no log_seal / next_log_policy key needed) mints a fresh UTXO chain
G' -> S1 -> S2 and commits in S2 a seq=2 checkpoint that merely CLAIMS log_id = L1 (a genuine pre-TEA ancestor
listed in TEA.ancestor_log_ids).  A TEA-pinned verifier ADMITs a notary act that exists in no public log.

Controls:
  A. same lineage, NO TEA, expected_log_id = root L0, full cold predecessor_chain -> shadow item REFUSED
     (pinning a TEA must not be weaker than pinning expected_log_id: SPEC-05:164 shadow-log defense).
  B. same shadow but seq = 1 (log_id recomputable) -> REFUSED (the pinning works only at seq == 1).
  C. a GENUINE item inside L1 seq 2 under the same TEA -> ADMIT (the pre-TEA path itself is live).
Run from repo root: venv python -P -s <this file>
"""
from __future__ import annotations

import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import c24lib as L  # noqa: E402

sl, rm = L.sl, L.rm
DUMP: list = []


def mk_release(log_id, pin, sk, tag, chain):
    art = {"digest": L._h32(f"{tag}-art"), "scheme": "sha256"}
    p = {
        "artifact_identity": art, "genesis": L.GENESIS_MAIN, "issuer": copy.deepcopy(pin),
        "lifecycle": "log_tracked", "log_id": log_id, "network": "main",
        "product_id": "org.example/app", "release_seq": 7, "released_at": 1795219400,
        "target_sha256": sl.artifact_target_id(art), "type": "seallink-release/1", "version_str": "6.6.6",
    }
    return sl.sign_envelope(p, [sk])


def scenario(role: str) -> dict:
    holder: dict = {}
    mk_item = L.mk_notary_act if role == "notary" else mk_release
    runner = "notary_act" if role == "notary" else "release"
    item_key = "notary" if role == "notary" else "release"
    dk = "act" if role == "notary" else "rel"
    module = "core" if role == "notary" else "artifact-notarization"

    def items(ei, s, lid, pin, sk, ch):
        if ei == 1 and s == 2:  # genuine item inside L1 seq 2 (positive control C)
            env = mk_item(lid, pin, sk, f"c24-shadow-genuine-{role}", ch)
            holder["genuine"] = env
            return [env]
        return []

    # L0 (1 cp, handover) -> L1 (3 cps, handover at seq 3) -> L2 (1 cp, handover) -> L3 (2 cps, head non-terminal)
    lin = L.build_lineage(f"c24-shadow-{role}", [1, 3, 1, 2], role=role, items=items)
    ch = lin["chain"]
    e0, e1, e2, e3 = lin["epochs"]
    L1 = e1["log_id"]
    tea = L.tea_for(lin, 3, 0)  # TEA = L3 seq 1 (non-terminal), ancestors [L0, L1, L2]
    assert tea["ancestor_log_ids"] == [e0["log_id"], e1["log_id"], e2["log_id"]]
    head_env, head_tx = e3["cps"][1], e3["txs"][1]  # head = L3 seq 2 (TEA.seq + 1, pow2 -> direct continuation)
    h_head = e3["hs"][1]

    # ---- the shadow chain: fresh funding G', S1 (0x14 junk), S2 (0x14 committing the shadow checkpoint) ----
    def build_shadow(seq: int) -> tuple[dict, dict, dict]:
        c = copy.deepcopy(ch)
        thief_k = L._kp(f"c24-shadow-thief-seal-{role}-{seq}")  # attacker's OWN seal key; never the issuer's log_seal key
        t_pol = {"kind": "key", "pk": thief_k["comp"]}
        t_spk = L._spk_hex(t_pol)
        g_tx, s1_tx, s2_tx = (L._h32(f"c24-shadow-{role}-{x}-{seq}") for x in ("G", "S1", "S2"))
        h_g, h1, h2 = h_head - 12, h_head - 9, h_head - 6
        sh_act = mk_item(L1, lin["iss_role_pin"], lin["iss_role"]["sk"], f"c24-shadow-secret-{role}-{seq}", c)
        leaf = sl.log_entry_digest(0x01, sl.content_addr(sh_act))
        b_root, b_pfs = sl.build_log_batch_root([leaf])
        g_op = {"txid": g_tx, "vout": 0}
        p = {
            "batch_count": 1, "batch_root": b_root,
            "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT if seq == 1 else sl.ckpt_leaf(1, L._h32("junk-sid")).hex(),
            "cumulative_entries_count": 1 if seq == 1 else 2,
            "denials_root": sl.SMT_EMPTY_ROOT, "genesis": L.GENESIS_MAIN, "genesis_seal_outpoint": g_op,
            "issuer": lin["iss_role_pin"], "log_id": L1, "network": "main",
            "next_log_policy": t_pol, "next_log_vout": 1,
            "predecessor_log_id": e0["log_id"],
            "prev_log_outpoint": g_op if seq == 1 else {"txid": s1_tx, "vout": 1},
            "role": role, "seq": seq, "terminal": False, "type": "seallink-log-checkpoint/1",
        }
        if seq == 1:
            p["predecessor_terminal_denials_root"] = sl.SMT_EMPTY_ROOT
        else:
            p["prev_checkpoint_id"] = L._h32("junk-sid")
        env = sl.sign_envelope(p, [lin["iss_role"]["sk"]])  # signed with the CURRENT link.notary key only
        c["txs"][g_tx] = {"confirmed_height": h_g, "outputs": {"0": {"script_pubkey_hex": t_spk, "value_sat": 5000}}}
        if seq == 1:
            c["txs"][g_tx]["outputs"]["0"]["spent_by_txid"] = s2_tx
            prev_in = rm.make_policy_input(g_tx, 0, t_pol)
        else:
            c["txs"][g_tx]["outputs"]["0"]["spent_by_txid"] = s1_tx
            junk_op = sl.encode_opreturn(0x14, L._h32("c24-shadow-junk")).hex()
            c["txs"][s1_tx] = {
                "confirmed_height": h1, "inputs": [rm.make_policy_input(g_tx, 0, t_pol)],
                "outputs": {"0": {"script_pubkey_hex": junk_op, "value_sat": 0},
                            "1": {"script_pubkey_hex": t_spk, "value_sat": 4000, "spent_by_txid": s2_tx}},
            }
            prev_in = rm.make_policy_input(s1_tx, 1, t_pol)
        c["txs"][s2_tx] = {
            "confirmed_height": h2, "inputs": [prev_in],
            "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x14, sl.content_addr(env)).hex(), "value_sat": 0},
                        "1": {"script_pubkey_hex": t_spk, "value_sat": 3000}},
        }
        import build_draft22_suite as bd22
        bd22._populate_blocks(c)
        lctx = {
            "batch_proof": b_pfs[leaf], "checkpoint": env, "checkpoint_txid": s2_tx,
            "head_checkpoint": head_env, "head_checkpoint_txid": head_tx,
            "smt_proof": sl.smt_prove({}, f"{dk}:{sl.object_id(sh_act['payload'])}|*"),
        }
        return c, sh_act, lctx

    out = {}
    # Attack: TEA-pinned verifier, shadow seq 2 claiming log_id = L1
    c2, act2, lctx2 = build_shadow(2)
    case_attack = L.mk_case(f"c24-shadow-attack-{role}", runner, {"chain": c2, item_key: act2, "log_ctx": lctx2, "trusted_epoch_anchor": tea}, module=module)
    DUMP.append(case_attack)
    out["attack_tea_shadow_seq2"] = L.run(case_attack)

    # Control A: same shadow, no TEA, expected_log_id = root, full cold predecessor_chain L2 -> L1 -> L0
    lctx2a = copy.deepcopy(lctx2)
    lctx2a["predecessor_chain"] = L.pred_chain_for(lin, 3, 0)
    case_a = L.mk_case(f"c24-shadow-ctlA-{role}", runner, {"chain": c2, item_key: act2, "log_ctx": lctx2a, "expected_log_id": lin["root_log_id"]}, module=module)
    DUMP.append(case_a)
    out["ctlA_expected_log_id_cold_chain"] = L.run(case_a)

    # Control B: shadow at seq 1 (log_id recomputable -> genesis pinned)
    c1, act1, lctx1 = build_shadow(1)
    case_b = L.mk_case(f"c24-shadow-ctlB-{role}", runner, {"chain": c1, item_key: act1, "log_ctx": lctx1, "trusted_epoch_anchor": tea}, module=module)
    DUMP.append(case_b)
    out["ctlB_tea_shadow_seq1"] = L.run(case_b)

    # Control C: genuine item in L1 seq 2 via the pre-TEA path
    g = holder["genuine"]
    _, _, gpf = e1["items"][sl.object_id(g["payload"])]
    lctx_g = {
        "batch_proof": gpf, "checkpoint": e1["cps"][1], "checkpoint_txid": e1["txs"][1],
        "head_checkpoint": head_env, "head_checkpoint_txid": head_tx,
        "smt_proof": sl.smt_prove({}, f"{dk}:{sl.object_id(g['payload'])}|*"),
    }
    case_c = L.mk_case(f"c24-shadow-ctlC-{role}", runner, {"chain": copy.deepcopy(ch), item_key: g, "log_ctx": lctx_g, "trusted_epoch_anchor": tea}, module=module)
    DUMP.append(case_c)
    out["ctlC_tea_genuine_L1_seq2"] = L.run(case_c)

    # Control A': the GENUINE item through the no-TEA cold path (expected_log_id = root) ADMITs, so A's refusal is shadow-specific
    lctx_ga = copy.deepcopy(lctx_g)
    lctx_ga["predecessor_chain"] = L.pred_chain_for(lin, 3, 0)
    lctx_ga["checkpoints_proof"] = L.inc_proof(lin, 1, 2, 3)
    case_ga = L.mk_case(f"c24-shadow-ctlA2-{role}", runner, {"chain": copy.deepcopy(ch), item_key: g, "log_ctx": lctx_ga, "expected_log_id": lin["root_log_id"]}, module=module)
    DUMP.append(case_ga)
    out["ctlA2_genuine_expected_log_id_cold"] = L.run(case_ga)
    return out


def main() -> int:
    ok_all = True
    for role in ("notary", "release"):
        out = scenario(role)
        for k, v in out.items():
            print(f"[{role:7s}] {k:36s} -> {v[0]} {v[1]}")
        ok_all = ok_all and (
            out["attack_tea_shadow_seq2"] == ("ADMIT", None)
            and out["ctlA_expected_log_id_cold_chain"][0] == "REFUSE"
            and out["ctlB_tea_shadow_seq1"][0] == "REFUSE"
            and out["ctlC_tea_genuine_L1_seq2"] == ("ADMIT", None)
            and out["ctlA2_genuine_expected_log_id_cold"] == ("ADMIT", None)
        )
    confirmed = ok_all
    import json as _json
    _json.dump(DUMP, open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'vector_shapes_pre_tea_shadow.json'), 'w'))
    if confirmed:
        print("RESULT: CONFIRMED  TEA-pinned verifier ADMITs a seq-2 shadow checkpoint claiming pre-TEA log_id L1 (genesis not pinned); expected_log_id path and seq-1 shadow refuse")
        return 0
    print("RESULT: NOT-CONFIRMED  outcomes differ from the hypothesis")
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except SystemExit:
        raise
    except Exception as e:  # noqa: BLE001
        import traceback
        traceback.print_exc()
        print(f"RESULT: NOT-CONFIRMED  error {type(e).__name__}: {e}")
        sys.exit(2)
