#!/usr/bin/env python3
"""PoC (logs slice): cold stateless verifiers can NEVER verify any item of a long-lived 0x14 log lineage.

Claim: SPEC-05 §6.1/§6.2 bound every cold (fresh) verification call to `predecessor_chain <= 64` hops and a
shared cumulative budget `max_total_0x14_steps = 16384`, and require that EVERY predecessor log is authenticated
bottom-up back to the root log (no trust anchor).  The documented remedy ("cold verifiers on long-lived logs pin
a recent epoch expected_log_id", SPEC-05 §6.1, ADR-035) is a pure membership check and does not shorten the walk.

Part 1: 65 handovers (each log = 1 checkpoint)            -> cold verifier refuses forever, stateful admits.
Part 2: spec-recommended cadence (handover every 4096 cps)  -> cold verifier refuses after only 4 handovers.

Everything is executed through the real reference verifier (tools/seallink_verifier.py); the credential checks go
through bss.execute_security_case (the CI dispatcher).
"""
from __future__ import annotations

import argparse
import copy
import sys
import time

ap = argparse.ArgumentParser()
ap.add_argument("--repo", default=str(__import__("pathlib").Path(__file__).resolve().parents[2]))
ap.add_argument("--skip-part2", action="store_true")
a = ap.parse_args()
sys.path.insert(0, a.repo + "/tools")
import build_refusal_matrix as rm  # noqa: E402
import build_security_suite as bss  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

GEN = rm.GENESIS_MAIN


def h32(label: str) -> str:
    return sl.sha256(f"poc-logs-coldwalk:{label}".encode()).hex()


def kp(label: str) -> dict:
    sk = sl.deterministic_privkey(f"poc-logs-coldwalk:{label}")
    return {"sk": sk, "xonly": sl.xonly_pubkey(sk), "comp": sl.compressed_pubkey(sk)}


def spk(pol: dict) -> str:
    return sl.compile_script_policy(pol)[0].hex()


def new_world(tag: str) -> dict:
    fx = rm._base_invocation_fixture()
    own, role, seal = kp(f"{tag}-own"), kp(f"{tag}-cred"), kp(f"{tag}-seal")
    own_pol = {"kind": "key", "pk": own["comp"]}
    seal_pol = {"kind": "key", "pk": seal["comp"]}
    reg = {"txid": h32(f"{tag}-reg"), "vout": 0}
    name = f"id/poc-{tag}"
    pin = {"name": name, "owner_policy": own_pol, "registration": reg, "role_policy": {"m": 1, "pks": [role["xonly"]]}}
    chain = copy.deepcopy(fx["chain"])
    chain["names"][name] = sv.make_name_history(name, reg, own_pol, {"link": {"cred": role["xonly"]}}, first_height=749000, update_height=749100)
    gen_tx = h32(f"{tag}-gen")
    chain["txs"][gen_tx] = {"block_hash": h32(f"{tag}-gen-blk"), "confirmed_height": 749150,
                            "inputs": [rm.make_policy_input(h32(f"{tag}-fund"), 0, own_pol)],
                            "outputs": {"0": {"script_pubkey_hex": spk(seal_pol)}}}
    chain["txs"][h32(f"{tag}-fund")] = {"block_hash": h32(f"{tag}-fund-blk"), "confirmed_height": 749140,
                                        "outputs": {"0": {"script_pubkey_hex": spk(own_pol)}}}
    chain.setdefault("blocks", {})
    chain["blocks"][h32(f"{tag}-gen-blk")] = 749150
    chain["blocks"][h32(f"{tag}-fund-blk")] = 749140
    return {"fx": fx, "chain": chain, "role": role, "seal_pol": seal_pol, "pin": pin, "name": name, "reg": reg,
            "gen_op": {"txid": gen_tx, "vout": 0}, "tag": tag}


def make_cred(w: dict, log_id: str, label: str) -> dict:
    fx = w["fx"]
    p = {"claims": {"degree": "MSc", "label": label}, "credential_kind": "education/diploma", "genesis": GEN,
         "issued_at": 1795219000, "issuer": w["pin"], "lifecycle": "log_tracked", "log_id": log_id, "network": "main",
         "not_before_height": 749100,
         "subject": {"mode": "name", "name_pin": {"name": "id/alice", "owner_policy": fx["_alice_owner_pol"], "registration": fx["_alice_reg"]}},
         "type": "seallink-credential/1"}
    return sl.sign_envelope(p, [w["role"]["sk"]])


def add_tx(chain: dict, txid: str, prev_op: dict, prev_pol: dict, commit_hex: str, height: int, out1_pol: dict | None) -> None:
    bh = h32(f"blk-{height}")
    chain["txs"][txid] = {"block_hash": bh, "confirmed_height": height,
                          "inputs": [rm.make_policy_input(prev_op["txid"], prev_op["vout"], prev_pol)],
                          "opreturn_hex": sl.encode_opreturn(0x14, commit_hex).hex(),
                          "outputs": ({"1": {"script_pubkey_hex": spk(out1_pol)}} if out1_pol else {})}
    chain["txs"][prev_op["txid"]]["outputs"].setdefault(str(prev_op["vout"]), {"script_pubkey_hex": spk(prev_pol)})["spent_by_txid"] = txid
    chain["blocks"][bh] = height


def seq1_cp(w: dict, gen_op: dict, *, pred: tuple[str, str] | None, terminal: bool, batch: list[str]) -> dict:
    lid = sl.compute_log_id("main", GEN, "cred", w["name"], w["reg"], gen_op,
                            predecessor_log_id=pred[0] if pred else None,
                            predecessor_terminal_denials_root=pred[1] if pred else None)
    root, proofs = sl.build_log_batch_root(batch)
    p = {"batch_count": len(batch), "batch_root": root, "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
         "cumulative_entries_count": len(batch), "denials_root": pred[1] if pred else sl.SMT_EMPTY_ROOT,
         "genesis": GEN, "genesis_seal_outpoint": gen_op, "issuer": w["pin"], "log_id": lid, "network": "main",
         "prev_log_outpoint": gen_op, "role": "cred", "seq": 1, "terminal": terminal, "type": "seallink-log-checkpoint/1"}
    if pred:
        p["predecessor_log_id"] = pred[0]
        p["predecessor_terminal_denials_root"] = pred[1]
    if terminal:
        p["handover_next_policy"], p["handover_next_vout"] = w["seal_pol"], 1
    else:
        p["next_log_policy"], p["next_log_vout"] = w["seal_pol"], 1
    return {"env": sl.sign_envelope(p, [w["role"]["sk"]]), "lid": lid, "proofs": proofs}


def finish(chain: dict, tip: int, ctx: dict) -> dict:
    rm.sync_chain_tip(chain, height=tip, tip_hash=h32(f"tip-{tip}"))
    chain["blocks"][h32(f"tip-{tip}")] = tip
    rm.normalize_chain_fixture(chain, wire_context=ctx, upgrade_witness_w=True, strip_bare_opreturn=True)
    return chain


def cred_case(chain: dict, cred: dict, log_ctx: dict, **extra) -> dict:
    inp = {"chain": chain, "credential": cred, "log_ctx": log_ctx}
    inp.update(extra)
    return {"id": "poc-logs-coldwalk", "runner": "credential", "module": "core", "inputs": inp}


def verifier(max_steps: int = 16384) -> sv.Tier1Verifier:
    return sv.Tier1Verifier(pinned_network="main", pinned_genesis=GEN, operator_min_depth=1, enforce_schemas=True,
                            require_jsonschema=True, max_total_0x14_steps=max_steps)


def build_part1(n_pred: int) -> dict:
    """n_pred predecessor logs (each a single seq=1 terminal handover checkpoint) + head log (seq=1 non-terminal)."""
    w = new_world(f"p1-{n_pred}")
    chain = w["chain"]
    gen_op, pred = w["gen_op"], None
    prev_pol = w["seal_pol"]
    terminals, h = [], 749200
    cred_old = None
    for i in range(n_pred):
        # The OLDEST log L_0 also contains a historical diploma (cred_old)
        if i == 0:
            lid0 = sl.compute_log_id("main", GEN, "cred", w["name"], w["reg"], gen_op)
            cred_old = make_cred(w, lid0, "old-diploma-in-L0")
            batch = [sl.log_entry_digest(0x01, sl.content_addr(cred_old))]
        else:
            batch = []
        cp = seq1_cp(w, gen_op, pred=pred, terminal=True, batch=batch)
        txid = h32(f"p1-{n_pred}-L{i}")
        add_tx(chain, txid, gen_op, prev_pol, sl.content_addr(cp["env"]), h, w["seal_pol"])
        terminals.append({"checkpoint": cp["env"], "checkpoint_txid": txid, "_lid": cp["lid"], "_proofs": cp["proofs"], "_batch": batch})
        pred = (cp["lid"], sl.SMT_EMPTY_ROOT)
        gen_op = {"txid": txid, "vout": 1}
        h += 1
    # head log L_n (non-terminal) whose seq=1 batch contains a fresh diploma (cred_new)
    lid_head = sl.compute_log_id("main", GEN, "cred", w["name"], w["reg"], gen_op, predecessor_log_id=pred[0], predecessor_terminal_denials_root=pred[1])
    cred_new = make_cred(w, lid_head, "new-diploma-in-head-log")
    e_new = sl.log_entry_digest(0x01, sl.content_addr(cred_new))
    head = seq1_cp(w, gen_op, pred=pred, terminal=False, batch=[e_new])
    assert head["lid"] == lid_head
    head_tx = h32(f"p1-{n_pred}-head")
    add_tx(chain, head_tx, gen_op, prev_pol, sl.content_addr(head["env"]), h, w["seal_pol"])
    pred_chain = [{"checkpoint": t["checkpoint"], "checkpoint_txid": t["checkpoint_txid"]} for t in reversed(terminals)]
    ctx = {"cps": [t["checkpoint"] for t in terminals] + [head["env"]]}
    finish(chain, h + 10, ctx)
    log_ctx_new = {"checkpoint": head["env"], "checkpoint_txid": head_tx, "batch_proof": head["proofs"][e_new],
                   "smt_proof": sl.smt_prove({}, f"cred:{sl.object_id(cred_new['payload'])}|*"), "predecessor_chain": pred_chain}
    e_old = terminals[0]["_batch"][0]
    log_ctx_old = {"checkpoint": terminals[0]["checkpoint"], "checkpoint_txid": terminals[0]["checkpoint_txid"],
                   "head_checkpoint": head["env"], "head_checkpoint_txid": head_tx,
                   "batch_proof": terminals[0]["_proofs"][e_old],
                   "smt_proof": sl.smt_prove({}, f"cred:{sl.object_id(cred_old['payload'])}|*"), "predecessor_chain": pred_chain}
    return {"w": w, "chain": chain, "terminals": terminals, "head_env": head["env"], "head_tx": head_tx, "lid_head": lid_head,
            "cred_new": cred_new, "cred_old": cred_old, "log_ctx_new": log_ctx_new, "log_ctx_old": log_ctx_old}


def stateful_follow(fx1: dict) -> sv.FencedJournal:
    """Simulate a verifier that has followed the lineage live from L_0 (persisting every terminal log-head as it appeared)."""
    v = verifier()
    j = sv.FencedJournal(h32("stateful-journal"), chain_scope=("main", GEN))
    full = fx1["chain"]
    for i, t in enumerate(fx1["terminals"]):
        # chain state at the time L_i was the head: its handover output (vout 1) not yet spent
        snap = copy.deepcopy(full)
        nxt = fx1["terminals"][i + 1]["checkpoint_txid"] if i + 1 < len(fx1["terminals"]) else fx1["head_tx"]
        snap["txs"][t["checkpoint_txid"]]["outputs"]["1"].pop("spent_by_txid", None)
        snap["txs"].pop(nxt, None)
        r = v.verify_log_checkpoint(t["checkpoint"], t["checkpoint_txid"], sv.ChainView(snap), journal=j, is_head=True)
        assert r.verdict == "ADMIT", (i, r.refusal_code)
    return j


print("=== Part 1: 64-hop cold ceiling (each predecessor log has exactly 1 checkpoint) ===")
for n in (64, 65):
    f1 = build_part1(n)
    cold_new = bss.execute_security_case(cred_case(f1["chain"], f1["cred_new"], f1["log_ctx_new"]))
    cold_pin = bss.execute_security_case(cred_case(f1["chain"], f1["cred_new"], f1["log_ctx_new"], expected_log_id=f1["lid_head"]))
    cold_old = bss.execute_security_case(cred_case(f1["chain"], f1["cred_old"], f1["log_ctx_old"]))
    print(f"[{n} predecessor logs] cold verify NEW diploma (full predecessor_chain of {n})            -> {cold_new}")
    print(f"[{n} predecessor logs] cold verify NEW diploma + expected_log_id pinned to current epoch  -> {cold_pin}")
    print(f"[{n} predecessor logs] cold verify OLD diploma (anchored in L_0)                          -> {cold_old}")
    if n == 65:
        # A cold verifier cannot shorten the walk: pin the CURRENT epoch and present only the 64 newest predecessors
        lc_trunc = copy.deepcopy(f1["log_ctx_new"])
        lc_trunc["predecessor_chain"] = lc_trunc["predecessor_chain"][:64]
        trunc = bss.execute_security_case(cred_case(f1["chain"], f1["cred_new"], lc_trunc, expected_log_id=f1["lid_head"]))
        print(f"[{n} predecessor logs] cold verify NEW, only 64 newest predecessors + pinned epoch         -> {trunc}")
        lc_none = copy.deepcopy(f1["log_ctx_new"])
        lc_none.pop("predecessor_chain")
        nopc = bss.execute_security_case(cred_case(f1["chain"], f1["cred_new"], lc_none, expected_log_id=f1["lid_head"]))
        print(f"[{n} predecessor logs] cold verify NEW, no predecessor_chain + pinned epoch                -> {nopc}")
        # Stateful verifier that followed the lineage live
        j = stateful_follow(f1)
        v = verifier()
        lc_sf = copy.deepcopy(f1["log_ctx_new"])
        lc_sf.pop("predecessor_chain")
        r_sf = v.verify_credential(f1["cred_new"], None, sv.ChainView(f1["chain"]), journal=j, log_ctx=lc_sf)
        lc_sf_old = copy.deepcopy(f1["log_ctx_old"])
        lc_sf_old.pop("predecessor_chain")
        r_sf_old = v.verify_credential(f1["cred_old"], None, sv.ChainView(f1["chain"]), journal=j, log_ctx=lc_sf_old)
        print(f"[{n} predecessor logs] STATEFUL verifier (followed lineage live) NEW diploma               -> {(r_sf.verdict, r_sf.refusal_code)}")
        print(f"[{n} predecessor logs] STATEFUL verifier (followed lineage live) OLD diploma               -> {(r_sf_old.verdict, r_sf_old.refusal_code)}")
        part1 = (cold_new == ("REFUSE", "CHAIN_FRAME_INVALID") and cold_pin == ("REFUSE", "CHAIN_FRAME_INVALID")
                 and cold_old[0] == "REFUSE" and trunc[0] == "REFUSE" and nopc[0] == "REFUSE"
                 and r_sf.verdict == "ADMIT" and r_sf_old.verdict == "ADMIT")
    else:
        part1_boundary = cold_new == ("ADMIT", None) and cold_old == ("ADMIT", None)

print(f"Part 1 boundary (64 admits cold): {part1_boundary}; Part 1 DoS (65 refuses cold, stateful admits): {part1}")

part2 = True
if not a.skip_part2:
    print("\n=== Part 2: spec cadence 'handover at least every <= 4096 checkpoints' vs max_total_0x14_steps = 16384 ===")

    def build_part2(n_full_logs: int, per_log: int = 4096, head_seq: int = 8) -> dict:
        w = new_world(f"p2-{n_full_logs}")
        chain = w["chain"]
        gen_op, pred, h = w["gen_op"], None, 749200
        pol = w["seal_pol"]
        terminals = []
        for li in range(n_full_logs):
            lid = sl.compute_log_id("main", GEN, "cred", w["name"], w["reg"], gen_op,
                                    predecessor_log_id=pred[0] if pred else None, predecessor_terminal_denials_root=pred[1] if pred else None)
            prev_op = gen_op
            for s in range(1, per_log):  # seq 1..per_log-1: unsigned-payload spine txs (cold walk only inspects UTXO links)
                txid = h32(f"p2-{n_full_logs}-L{li}-s{s}")
                add_tx(chain, txid, prev_op, pol, h32(f"commit-{li}-{s}"), h, pol)
                prev_op = {"txid": txid, "vout": 1}
                h += 1
            # terminal handover checkpoint at seq = per_log (signed, fully valid payload)
            tp = {"batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT, "checkpoints_root": h32(f"cr-{li}"),
                  "cumulative_entries_count": 0, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GEN, "genesis_seal_outpoint": gen_op,
                  "handover_next_policy": pol, "handover_next_vout": 1, "issuer": w["pin"], "log_id": lid, "network": "main",
                  "prev_checkpoint_id": h32(f"pc-{li}"), "prev_log_outpoint": prev_op, "role": "cred", "seq": per_log,
                  "terminal": True, "type": "seallink-log-checkpoint/1"}
            if pred:
                tp["predecessor_log_id"] = pred[0]
            tenv = sl.sign_envelope(tp, [w["role"]["sk"]])
            ttx = h32(f"p2-{n_full_logs}-L{li}-term")
            add_tx(chain, ttx, prev_op, pol, sl.content_addr(tenv), h, pol)
            h += 1
            terminals.append({"checkpoint": tenv, "checkpoint_txid": ttx})
            pred = (lid, sl.SMT_EMPTY_ROOT)
            gen_op = {"txid": ttx, "vout": 1}
        lid_head = sl.compute_log_id("main", GEN, "cred", w["name"], w["reg"], gen_op, predecessor_log_id=pred[0], predecessor_terminal_denials_root=pred[1])
        cred = make_cred(w, lid_head, f"head-diploma-{n_full_logs}")
        e1 = sl.log_entry_digest(0x01, sl.content_addr(cred))
        c1 = seq1_cp(w, gen_op, pred=pred, terminal=False, batch=[e1])
        tx1 = h32(f"p2-{n_full_logs}-head-1")
        add_tx(chain, tx1, gen_op, pol, sl.content_addr(c1["env"]), h, pol)
        h += 1
        prev_op = {"txid": tx1, "vout": 1}
        for s in range(2, head_seq):
            txid = h32(f"p2-{n_full_logs}-head-s{s}")
            add_tx(chain, txid, prev_op, pol, h32(f"hcommit-{s}"), h, pol)
            prev_op = {"txid": txid, "vout": 1}
            h += 1
        hp = {"batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT, "checkpoints_root": h32("hcr"), "cumulative_entries_count": 1,
              "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GEN, "genesis_seal_outpoint": gen_op, "issuer": w["pin"], "log_id": lid_head,
              "network": "main", "next_log_policy": pol, "next_log_vout": 1, "predecessor_log_id": pred[0], "prev_checkpoint_id": h32("hpc"),
              "prev_log_outpoint": prev_op, "role": "cred", "seq": head_seq, "terminal": False, "type": "seallink-log-checkpoint/1"}
        henv = sl.sign_envelope(hp, [w["role"]["sk"]])
        htx = h32(f"p2-{n_full_logs}-head")
        add_tx(chain, htx, prev_op, pol, sl.content_addr(henv), h, pol)
        pred_chain = [{"checkpoint": t["checkpoint"], "checkpoint_txid": t["checkpoint_txid"]} for t in reversed(terminals)]
        finish(chain, h + 10, {"cps": [t["checkpoint"] for t in terminals] + [c1["env"], henv]})
        # item proof: cp = seq-1 checkpoint of head log, proven into head.checkpoints_root?  The head is synthetic, so we
        # verify the HEAD CHECKPOINT itself (the first thing every log_tracked item verification must do).
        return {"chain": chain, "head": henv, "head_tx": htx, "pred_chain": pred_chain, "lid_head": lid_head,
                "steps_needed": n_full_logs * (per_log - 1) + (head_seq - 1)}

    for nlogs in (3, 4):
        t0 = time.time()
        f2 = build_part2(nlogs)
        case = {"id": "poc-logs-coldwalk-p2", "runner": "log_checkpoint", "module": "core",
                "inputs": {"chain": f2["chain"], "checkpoint": f2["head"], "checkpoint_txid": f2["head_tx"],
                           "predecessor_chain": f2["pred_chain"], "expected_log_id": f2["lid_head"]}}
        res = bss.execute_security_case(case)
        print(f"[{nlogs} predecessor logs x 4096 checkpoints, head seq 8] cold walk needs {f2['steps_needed']} steps "
              f"(budget 16384) -> verify_log_checkpoint(head, expected_log_id=current epoch) = {res}  [{time.time()-t0:.1f}s]")
        if nlogs == 3:
            part2 = part2 and res == ("ADMIT", None)
        else:
            part2 = part2 and res == ("REFUSE", "CHAIN_FRAME_INVALID")
            case_big = copy.deepcopy(case)
            case_big["inputs"]["max_total_0x14_steps"] = 1 << 20
            res_big = bss.execute_security_case(case_big)
            print(f"[{nlogs} predecessor logs] same fixture with max_total_0x14_steps raised to 2^20 (non-conforming) -> {res_big}")
            part2 = part2 and res_big == ("ADMIT", None)

ok = part1 and part1_boundary and part2
print()
if ok:
    print("RESULT: CONFIRMED cold verifiers permanently refuse every item of a 0x14 lineage after >64 handovers or >16384 "
          "cumulative cold steps (reached after 4 handovers at the spec's own 4096-checkpoint cadence); pinning a recent "
          "expected_log_id does not help, while stateful verifiers admit (permanent DoS for new verifiers)")
else:
    print("RESULT: NOT CONFIRMED")
