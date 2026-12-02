#!/usr/bin/env python3
"""PoC (domain: 0x14 handovers, companion to D18G-LOG-01): an HONEST operator that obeys
"Operators SHOULD execute a handover at least every <= 4096 checkpoints" is still locked out of
every fresh cold verifier after ~16384 cumulative checkpoints, because the per-call
max_total_0x14_steps budget is shared across ALL predecessor hops back to the original genesis and
a pinned recent-epoch expected_log_id does not shorten the walk.

Lineage: L0..L3 each exactly 4096 checkpoints ending in a terminal-with-handover checkpoint,
L4 at seq 10. Cold verification of L4's head needs the full predecessor_chain (log_id at seq >= 2
cannot even be recomputed without the predecessor terminal denials_root) and walks
4 x 4095 + 9 = 16389 > 16384 seal hops.
Only the 4 terminal checkpoints and L4's head are signed (the cold walk never reads the
intermediate envelopes; it authenticates the UTXO spine, 0x14 framing and Profile W).
"""
from __future__ import annotations

import copy
import os
import sys
import time


def _repo_root() -> str:
    d = os.path.abspath(os.path.dirname(__file__))
    while d != "/":
        if os.path.isfile(os.path.join(d, "tools", "seallink_verifier.py")):
            return d
        d = os.path.dirname(d)
    raise SystemExit("repo root not found")


REPO = _repo_root()
sys.path.insert(0, os.path.join(REPO, "tools"))

import build_draft11_suite as bd11  # noqa: E402
import build_refusal_matrix as rm  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

GEN = rm.GENESIS_MAIN


def _h32(s: str) -> str:
    return sl.sha256(s.encode()).hex()


def main() -> int:
    t0 = time.time()
    eco = bd11._build_log_ecosystem("poc-lin", role="notary")
    sk, seal_pol, name, reg = eco["iss_role"]["sk"], eco["seal_pol"], eco["iss_name"], eco["iss_reg"]
    pin = eco["iss_role_pin"]
    seal_spk = sl.compile_script_policy(seal_pol)[0].hex()
    ch = copy.deepcopy(eco["chain_at_cp1"])
    ch["txs"].pop(eco["cp1_tx"])
    ch["txs"][eco["gen_op"]["txid"]]["outputs"]["0"].pop("spent_by_txid", None)
    rm.normalize_chain_fixture(ch, extra_policies=[seal_pol, eco["iss_pol"]], upgrade_witness_w=True)
    blocks = ch["blocks"]
    h2b = {h: b for b, h in blocks.items()}

    def blk(h: int) -> str:
        if h not in h2b:
            b = _h32(f"poc-lin-blk-{h}")
            h2b[h] = b
            blocks[b] = h
        return h2b[h]

    sizes = [4096, 4096, 4096, 4096, 10]
    gen_op = eco["gen_op"]
    pred_lid, pred_dr = None, None
    terminals: list[dict] = []
    prev_tx, prev_vout = gen_op["txid"], gen_op["vout"]
    n_tx = 0
    head_env = head_tx = lid = None
    for e, S in enumerate(sizes):
        lid = sl.compute_log_id("main", GEN, "notary", name, reg, gen_op, predecessor_log_id=pred_lid, predecessor_terminal_denials_root=pred_dr)
        for s in range(1, S + 1):
            terminal = e < 4 and s == S
            p = {"batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT, "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT if s == 1 else _h32(f"r{e}-{s}"),
                 "cumulative_entries_count": 0, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GEN, "genesis_seal_outpoint": gen_op,
                 "issuer": pin, "log_id": lid, "network": "main", "prev_log_outpoint": {"txid": prev_tx, "vout": prev_vout},
                 "role": "notary", "seq": s, "terminal": terminal, "type": "seallink-log-checkpoint/1"}
            if s >= 2:
                p["prev_checkpoint_id"] = _h32(f"sid{e}-{s - 1}")
            if pred_lid is not None:
                p["predecessor_log_id"] = pred_lid
                if s == 1:
                    p["predecessor_terminal_denials_root"] = pred_dr
            if terminal:
                p["handover_next_policy"], p["handover_next_vout"] = seal_pol, 1
            else:
                p["next_log_policy"], p["next_log_vout"] = seal_pol, 1
            signed = terminal or (e == 4 and s == S)
            env = sl.sign_envelope(p, [sk]) if signed else None
            commit = sl.content_addr(env) if env else sl.sha256(sl.jcs_encode(p)).hex()
            tx = _h32(f"poc-lin-{e}-{s}")
            h = 749150 + 1 + n_tx // 25
            ch["txs"][tx] = {"block_hash": blk(h), "block_time": 1795220000, "confirmed_height": h,
                             "inputs": [rm.make_policy_input(prev_tx, prev_vout, seal_pol)],
                             "opreturn_hex": sl.encode_opreturn(0x14, commit).hex(), "outputs": {"1": {"script_pubkey_hex": seal_spk}}}
            ch["txs"][prev_tx]["outputs"][str(prev_vout)]["spent_by_txid"] = tx
            prev_tx, prev_vout = tx, 1
            n_tx += 1
            if terminal:
                terminals.append({"checkpoint": env, "checkpoint_txid": tx})
            if e == 4 and s == S:
                head_env, head_tx = env, tx
        pred_lid, pred_dr = lid, sl.SMT_EMPTY_ROOT
        gen_op = {"txid": prev_tx, "vout": 1}
    print(f"built lineage L0..L4 (checkpoints per epoch {sizes}, {n_tx} 0x14 txs, max height {749151 + (n_tx - 1) // 25}) in {time.time() - t0:.1f}s")
    pchain = list(reversed(terminals))  # newest-to-oldest
    chv = sv.ChainView(ch)
    ok = True
    v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=GEN, operator_min_depth=1, enforce_schemas=True, require_jsonschema=False)
    r = v.verify_log_checkpoint(head_env, head_tx, chv, predecessor_chain=pchain, expected_log_id=lid)
    print(f"[1] fresh cold verifier, L4 head (seq 10), full predecessor_chain, expected_log_id pinned to L4 (the recent epoch) -> {r.verdict} {r.refusal_code}")
    ok &= r.verdict == "REFUSE" and r.refusal_code == "CHAIN_FRAME_INVALID"
    r = v.verify_log_checkpoint(head_env, head_tx, chv, expected_log_id=lid)
    print(f"[2] same without predecessor_chain (log_id of a handover log is not recomputable without it) -> {r.verdict} {r.refusal_code}")
    ok &= r.verdict == "REFUSE"
    r = sv.Tier1Verifier(pinned_network="main", pinned_genesis=GEN, operator_min_depth=1, enforce_schemas=True, require_jsonschema=False,
                         max_total_0x14_steps=20000).verify_log_checkpoint(head_env, head_tx, chv, predecessor_chain=pchain, expected_log_id=lid)
    print(f"[3] same as [1] with max_total_0x14_steps=20000 -> {r.verdict} {r.refusal_code} (lineage is valid; only the shared budget refuses)")
    ok &= r.verdict == "ADMIT"
    print(f"elapsed {time.time() - t0:.1f}s")
    if ok:
        print("CONFIRMED: an honest lineage that hands over every 4096 checkpoints (the SHOULD) becomes permanently unverifiable for fresh cold "
              "verifiers after ~16384 cumulative checkpoints; pinning the recent epoch's expected_log_id does not help")
        return 0
    print("NOT REPRODUCED")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
