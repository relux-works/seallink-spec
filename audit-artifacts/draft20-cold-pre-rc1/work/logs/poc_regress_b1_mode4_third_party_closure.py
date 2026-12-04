#!/usr/bin/env python3
"""Regression of draft.19 B-1 (Mode 4 `cp_next_raw_hex` never bound `log_id`) on draft.20 + the D20-DEC-1 attack surface.

Expected on a FIXED tree: every third-party attempt below is refused with ZERO `LOG_COMPROMISED` closures, the
operator-made controls still close the right log, and this script ends `NOT REPRODUCED` (exit 1).

A1  draft.19 B-1 verbatim: attacker funds a throw-away output, spends it with `0x14 || SHA256(garbage)`, names the
    VICTIM's log_id, no cp_prev (bare genesis raw).                                   -> WIRE_MEMBER (schema), and
    with schema enforcement off                                                       -> CHAIN_FRAME_INVALID
A2  attacker runs their OWN log, supplies their own authentic cp_prev + raw garbage successor, names the VICTIM's
    log_id                                                                             -> refused
A3  victim's honest cp_prev (head, vout 1 unspent) + attacker tx that spends the victim tx's anyone-can-spend
    P2A sibling at vout 2 and carries `0x14 || SHA256(garbage)` ("sibling/dust" attack) -> refused (Profile W: a tx
    with a P2A input is never a SealLink 0x14 tx); A3b: Profile-W-clean attacker tx not spending vout 1 -> refused
A4  victim's honest handover (L1 terminal -> honest L2 seq=1) presented as Mode 4 (4a) "post-terminal zombie",
    naming L1 or L2                                                                    -> refused
A5  victim's permanent-EOL terminal with P2A at vout 1; attacker spends the P2A with a tx committing a structured
    `cp_next` (log_id = victim, seq+1) that the attacker signed with their own key     -> refused
A6  attacker's own terminal handover + raw garbage successor, naming the victim's L1 / victim's L2  -> refused
C1  control: the OPERATOR anchors malformed bytes after a non-terminal cp_prev         -> closes that log
C2  control: malformed spend of the operator's own handover output                    -> closes L2, never L1
"""
from __future__ import annotations

import copy
import os
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import loglab
from loglab import Lab, finish, res_str

GARBAGE = b'{"not":"a checkpoint"}'


def lc_closures(j) -> int:
    vals = j.closures.values() if isinstance(j.closures, dict) else j.closures
    return sum(1 for c in vals if isinstance(c, dict) and c.get("cause") == "LOG_COMPROMISED")


def main() -> None:
    repo = loglab.parse_repo_arg()
    lab = Lab(repo)
    sl = lab.sl
    # ---- victim: honest notary with two lineages --------------------------------------------------------------
    vic = lab.issuer("victim", ("notary",))
    vlog = lab.new_log(vic, "notary", "victim-L", gen_height=749100)
    v_act = lab.notary_act(vlog, "victim-act")
    v1 = vlog.checkpoint(749200, entries=[v_act["leaf"]])
    v2 = vlog.checkpoint(749300)
    # give the victim head an anyone-can-spend P2A anchor at vout 2 (canonical layout allows P2A at vout >= 2)
    lab.ch["txs"][v2.txid]["outputs"]["2"] = {"script_pubkey_hex": loglab.P2A_SPK_HEX}

    hlog = lab.new_log(vic, "notary", "victim-H1", gen_height=749110)   # victim's handover lineage H1 -> H2
    h1 = hlog.checkpoint(749210, terminal=True, handover=True)
    h2log = hlog.successor("victim-H2")
    h2 = h2log.checkpoint(749310)

    elog = lab.new_log(vic, "notary", "victim-EOL", gen_height=749120)  # victim's retired log (permanent EOL, P2A at vout 1)
    e_act = lab.notary_act(elog, "victim-eol-act")
    e1 = elog.checkpoint(749220, entries=[e_act["leaf"]])
    e2 = elog.checkpoint(749320, terminal=True, eol_p2a=True)

    # ---- attacker: own name, own keys, own UTXOs --------------------------------------------------------------
    att = lab.issuer("attacker", ("notary",))
    akey = lab.kp("attacker-wallet")
    apol = {"kind": "key", "pk": akey["comp"]}
    alog = lab.new_log(att, "notary", "attacker-L", gen_height=749130)
    a1 = alog.checkpoint(749230)
    a_raw_tx = lab.h32("attacker-raw-after-a1")
    lab.ch["txs"][a_raw_tx] = {
        "block_hash": lab.block(749330), "block_time": 1795220000, "confirmed_height": 749330,
        "inputs": [lab.policy_input(a1.txid, 1, alog.seal_pol)],
        "opreturn_hex": sl.encode_opreturn(0x14, sl.sha256(GARBAGE).hex()).hex(), "outputs": {},
    }
    lab.ch["txs"][a1.txid]["outputs"]["1"]["spent_by_txid"] = a_raw_tx
    atl = lab.new_log(att, "notary", "attacker-T1", gen_height=749140)
    at1 = atl.checkpoint(749240, terminal=True, handover=True)
    at_raw_tx = lab.h32("attacker-raw-after-at1")
    lab.ch["txs"][at_raw_tx] = {
        "block_hash": lab.block(749340), "block_time": 1795220000, "confirmed_height": 749340,
        "inputs": [lab.policy_input(at1.txid, 1, atl.seal_pol)],
        "opreturn_hex": sl.encode_opreturn(0x14, sl.sha256(GARBAGE).hex()).hex(), "outputs": {},
    }
    lab.ch["txs"][at1.txid]["outputs"]["1"]["spent_by_txid"] = at_raw_tx

    # A1: throw-away output + garbage 0x14
    throw = lab.funding_tx("attacker-throwaway", 749150, apol)
    a1_tx = lab.h32("attacker-a1-garbage")
    lab.ch["txs"][a1_tx] = {
        "block_hash": lab.block(749250), "block_time": 1795220000, "confirmed_height": 749250,
        "inputs": [lab.policy_input(throw["txid"], 0, apol)],
        "opreturn_hex": sl.encode_opreturn(0x14, sl.sha256(GARBAGE).hex()).hex(), "outputs": {},
    }
    lab.ch["txs"][throw["txid"]]["outputs"]["0"]["spent_by_txid"] = a1_tx
    # A3: spend victim v2's P2A sibling (vout 2)
    a3_tx = lab.h32("attacker-a3-p2a-sibling")
    lab.ch["txs"][a3_tx] = {
        "block_hash": lab.block(749350), "block_time": 1795220000, "confirmed_height": 749350,
        "inputs": [{"prev_txid": v2.txid, "prev_vout": 2, "prevout_script_pubkey_hex": loglab.P2A_SPK_HEX, "script_sig_hex": "", "witness": []}],
        "opreturn_hex": sl.encode_opreturn(0x14, sl.sha256(GARBAGE).hex()).hex(), "outputs": {},
    }
    lab.ch["txs"][v2.txid]["outputs"]["2"]["spent_by_txid"] = a3_tx
    # A3b: Profile-W-clean attacker tx (own P2WPKH input only) that merely CLAIMS to succeed the victim head
    throw2 = lab.funding_tx("attacker-throwaway-2", 749155, apol)
    a3b_tx = lab.h32("attacker-a3b-unlinked")
    lab.ch["txs"][a3b_tx] = {
        "block_hash": lab.block(749355), "block_time": 1795220000, "confirmed_height": 749355,
        "inputs": [lab.policy_input(throw2["txid"], 0, apol)],
        "opreturn_hex": sl.encode_opreturn(0x14, sl.sha256(GARBAGE).hex()).hex(), "outputs": {},
    }
    lab.ch["txs"][throw2["txid"]]["outputs"]["0"]["spent_by_txid"] = a3b_tx
    # A5: spend the EOL P2A (vout 1) with a structured, attacker-signed "zombie" cp_next
    zp = copy.deepcopy(e2.p)
    zp.update({"seq": 3, "prev_log_outpoint": {"txid": e2.txid, "vout": 1}, "prev_checkpoint_id": sl.checkpoint_state_id(e2.p),
               "checkpoints_root": sl.rfc9162_mth(elog._leaves()).hex(), "batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT})
    z_env = sl.sign_envelope(zp, [akey["sk"]])
    a5_tx = lab.h32("attacker-a5-eol-p2a")
    lab.ch["txs"][a5_tx] = {
        "block_hash": lab.block(749360), "block_time": 1795220000, "confirmed_height": 749360,
        "inputs": [{"prev_txid": e2.txid, "prev_vout": 1, "prevout_script_pubkey_hex": loglab.P2A_SPK_HEX, "script_sig_hex": "", "witness": []}],
        "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(z_env)).hex(), "outputs": {},
    }
    lab.ch["txs"][e2.txid]["outputs"]["1"]["spent_by_txid"] = a5_tx

    # ---- operator-made controls -------------------------------------------------------------------------------
    op = lab.issuer("sloppy-operator", ("notary",))
    clog = lab.new_log(op, "notary", "ctl-L", gen_height=749160)
    c1 = clog.checkpoint(749260)
    c_raw = lab.h32("ctl-raw-after-c1")
    lab.ch["txs"][c_raw] = {
        "block_hash": lab.block(749370), "block_time": 1795220000, "confirmed_height": 749370,
        "inputs": [lab.policy_input(c1.txid, 1, clog.seal_pol)],
        "opreturn_hex": sl.encode_opreturn(0x14, sl.sha256(GARBAGE).hex()).hex(), "outputs": {},
    }
    lab.ch["txs"][c1.txid]["outputs"]["1"]["spent_by_txid"] = c_raw
    tlog = lab.new_log(op, "notary", "ctl-T1", gen_height=749170)
    t1 = tlog.checkpoint(749270, terminal=True, handover=True)
    t_raw = lab.h32("ctl-raw-after-t1")
    lab.ch["txs"][t_raw] = {
        "block_hash": lab.block(749380), "block_time": 1795220000, "confirmed_height": 749380,
        "inputs": [lab.policy_input(t1.txid, 1, tlog.seal_pol)],
        "opreturn_hex": sl.encode_opreturn(0x14, sl.sha256(GARBAGE).hex()).hex(), "outputs": {},
    }
    lab.ch["txs"][t1.txid]["outputs"]["1"]["spent_by_txid"] = t_raw
    t2_lid = sl.compute_log_id("main", loglab.GENESIS_MAIN, "notary", op.name, op.reg, {"txid": t1.txid, "vout": 1},
                               predecessor_log_id=tlog.log_id, predecessor_terminal_denials_root=t1.p["denials_root"])

    ch = lab.chain()
    v = lab.verifier()
    v_ns = lab.sv.Tier1Verifier(pinned_network="main", pinned_genesis=loglab.GENESIS_MAIN, operator_min_depth=1, enforce_schemas=False)
    j = lab.journal("b1")
    raw_hex = GARBAGE.hex()

    def mode4(log_id, gen_op, *, pred_lid=None, **kw):
        f = {"fraud_mode": "invalid_checkpoint_chain", "genesis": loglab.GENESIS_MAIN, "genesis_seal_outpoint": copy.deepcopy(gen_op),
             "log_id": log_id, "network": "main", "role": "notary", "type": "seallink-log-fraud/1"}
        if pred_lid is not None:
            f["predecessor_log_id"] = pred_lid
        f.update(kw)
        return f

    attempts: list[tuple[str, object, dict]] = [
        ("A1  bare-genesis raw, victim log_id (schema on)", v, mode4(vlog.log_id, throw, cp_next_raw_hex=raw_hex, cp_next_txid=a1_tx)),
        ("A1' same, enforce_schemas=False", v_ns, mode4(vlog.log_id, throw, cp_next_raw_hex=raw_hex, cp_next_txid=a1_tx)),
        ("A1'' bare-genesis raw, victim log_id + victim genesis outpoint", v_ns, mode4(vlog.log_id, vlog.gen_op, cp_next_raw_hex=raw_hex, cp_next_txid=a1_tx)),
        ("A2  attacker cp_prev + raw, victim log_id / victim genesis", v, mode4(vlog.log_id, vlog.gen_op, cp_prev=copy.deepcopy(a1.env), cp_prev_txid=a1.txid, cp_next_raw_hex=raw_hex, cp_next_txid=a_raw_tx)),
        ("A2' attacker cp_prev + raw, victim log_id / attacker genesis", v, mode4(vlog.log_id, alog.gen_op, cp_prev=copy.deepcopy(a1.env), cp_prev_txid=a1.txid, cp_next_raw_hex=raw_hex, cp_next_txid=a_raw_tx)),
        ("A3  victim cp_prev + attacker tx spending P2A sibling vout 2", v, mode4(vlog.log_id, vlog.gen_op, cp_prev=copy.deepcopy(v2.env), cp_prev_txid=v2.txid, cp_next_raw_hex=raw_hex, cp_next_txid=a3_tx)),
        ("A3b victim cp_prev + Profile-W-clean attacker tx NOT spending the seal (vout 1)", v, mode4(vlog.log_id, vlog.gen_op, cp_prev=copy.deepcopy(v2.env), cp_prev_txid=v2.txid, cp_next_raw_hex=raw_hex, cp_next_txid=a3b_tx)),
        ("A4  honest handover H1term -> H2 seq1 as 4a, log_id = H1", v, mode4(hlog.log_id, hlog.gen_op, cp_prev=copy.deepcopy(h1.env), cp_prev_txid=h1.txid, cp_next=copy.deepcopy(h2.env), cp_next_txid=h2.txid)),
        ("A4' same, log_id = H2", v, mode4(h2log.log_id, h2log.gen_op, pred_lid=hlog.log_id, cp_prev=copy.deepcopy(h1.env), cp_prev_txid=h1.txid, cp_next=copy.deepcopy(h2.env), cp_next_txid=h2.txid)),
        ("A5  EOL terminal + attacker-signed structured zombie via P2A vout 1", v, mode4(elog.log_id, elog.gen_op, cp_prev=copy.deepcopy(e2.env), cp_prev_txid=e2.txid, cp_next=copy.deepcopy(z_env), cp_next_txid=a5_tx)),
        ("A5' EOL terminal + raw garbage via P2A vout 1", v, mode4(elog.log_id, elog.gen_op, cp_prev=copy.deepcopy(e2.env), cp_prev_txid=e2.txid, cp_next_raw_hex=sl.jcs_encode(z_env).hex(), cp_next_txid=a5_tx)),
        ("A6  attacker terminal handover + raw, log_id = victim H1", v, mode4(hlog.log_id, hlog.gen_op, cp_prev=copy.deepcopy(at1.env), cp_prev_txid=at1.txid, cp_next_raw_hex=raw_hex, cp_next_txid=at_raw_tx)),
        ("A6' attacker terminal handover + raw, log_id = victim H2", v, mode4(h2log.log_id, h2log.gen_op, pred_lid=hlog.log_id, cp_prev=copy.deepcopy(at1.env), cp_prev_txid=at1.txid, cp_next_raw_hex=raw_hex, cp_next_txid=at_raw_tx)),
    ]
    breaches = 0
    for name, ver, f in attempts:
        before = lc_closures(j)
        r = ver.verify_log_fraud(f, ch, journal=j)
        closed = lc_closures(j) - before
        bad = r.verdict == "ADMIT" or closed != 0
        breaches += int(bad)
        print(f"{name:66s} -> {res_str(r):28s} LOG_COMPROMISED closures +{closed}{'   <-- BREACH' if bad else ''}")

    # victim objects are untouched on the same journal
    r_v = v.verify_notary_act(copy.deepcopy(v_act["env"]), None, ch, journal=j, log_ctx=lab.item_log_ctx(vlog, v_act, v1, vlog, v2))
    r_e = v.verify_notary_act(copy.deepcopy(e_act["env"]), None, ch, journal=j, log_ctx=lab.item_log_ctx(elog, e_act, e1, elog, e2))
    r_h = v.verify_log_checkpoint(copy.deepcopy(h2.env), h2.txid, ch, journal=j, predecessor_chain=h2log.predecessor_chain())
    print(f"victim act (live log) after all attempts      -> {res_str(r_v)}")
    print(f"victim act (retired EOL log, P2A spent)       -> {res_str(r_e)}")
    print(f"victim handover head H2                       -> {res_str(r_h)}")

    # controls
    jc = lab.journal("b1-ctl")
    r_c1 = v.verify_log_fraud(mode4(clog.log_id, clog.gen_op, cp_prev=copy.deepcopy(c1.env), cp_prev_txid=c1.txid, cp_next_raw_hex=raw_hex, cp_next_txid=c_raw), ch, journal=jc)
    r_c2a = v.verify_log_fraud(mode4(tlog.log_id, tlog.gen_op, cp_prev=copy.deepcopy(t1.env), cp_prev_txid=t1.txid, cp_next_raw_hex=raw_hex, cp_next_txid=t_raw), ch, journal=jc)
    r_c2b = v.verify_log_fraud(mode4(t2_lid, {"txid": t1.txid, "vout": 1}, pred_lid=tlog.log_id, cp_prev=copy.deepcopy(t1.env), cp_prev_txid=t1.txid, cp_next_raw_hex=raw_hex, cp_next_txid=t_raw), ch, journal=jc)
    print(f"C1  operator's own malformed successor after non-terminal cp_prev -> {res_str(r_c1)} log_id==ctl-L: {r_c1.details.get('log_id') == clog.log_id}")
    print(f"C2a malformed spend of own handover output, naming L1            -> {res_str(r_c2a)}")
    print(f"C2b same, naming computed successor L2                           -> {res_str(r_c2b)} log_id==L2: {r_c2b.details.get('log_id') == t2_lid}")
    controls_ok = r_c1.verdict == "ADMIT" and r_c2a.verdict == "REFUSE" and r_c2b.verdict == "ADMIT"
    victims_ok = r_v.verdict == "ADMIT" and r_e.verdict == "ADMIT" and r_h.verdict == "ADMIT"

    if breaches or not victims_ok:
        finish(True, f"{breaches} third-party Mode 4 attempt(s) closed an honest log or victim objects stopped verifying (draft.19 B-1 class still open).")
    finish(False, f"draft.19 B-1 is FIXED on this tree: 0/{len(attempts)} third-party Mode 4 attempts produced a closure, victim objects still ADMIT, "
                  f"operator-made controls behave as specified ({'ok' if controls_ok else 'UNEXPECTED: ' + res_str(r_c1) + ' / ' + res_str(r_c2a) + ' / ' + res_str(r_c2b)}).")


if __name__ == "__main__":
    main()
