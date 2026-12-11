#!/usr/bin/env python3
"""PoC for H-57 [Class II — HIGH, Spec-Only / Clean-Room Divergence]:
SPEC-06 §4 Steps 5.5/7/8/9/10d and SPEC-07 §2.2(4) list verification steps linearly without
requiring `ReadOnlyJournalOverlay` isolation across Steps 5.5/7/8 or Migration Proofs (a)-(c),
causing a literal clean-room Go/Rust verifier to write closures/watermarks on unauthenticated
foreign-executor grants (Attack A) and invalid-`dest_accept_stmt` migrations (Attack B).
`tools/seallink_verifier.py` defends BOTH Attack A (`_verify_backing_grant_chain` L20605-20660 +
`_grant_targets_this_executor`) and Attack B (`verify_migration` L23181-23235 +
`_dest_accept_preauth_ok_mig`) with 0 journal mutations (negative control: local-executor Step 7
closure produces +1 write).
(Note: live `tools/` DOES have distinct post-Step-10d and bearer-session overlay breaks — see
`poc_S5_NEW1_premature_bg_overlay_commit.py` and `poc_S5_NEW2_bearer_session_raw_journal_mutation.py`.)
"""
from __future__ import annotations

import copy
import sys
import seallink_ref as sl
import seallink_verifier as sv

assert sv.jsonschema_available() is True, "Strict Draft 2020-12 jsonschema must be enabled"

GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"


def kp(seed: str) -> dict:
    sk = sl.deterministic_privkey(f"poc-h57:{seed}")
    pk33 = sl.compressed_pubkey(sk)
    return {
        "sk": sk, "pk33": pk33, "xonly": sl.xonly_pubkey(sk),
        "p2wpkh_spk": sl.compile_script_policy({"kind": "key", "pk": pk33})[0].hex(),
        "owner_pol": {"kind": "key", "pk": pk33},
    }


def h32(lbl: str) -> str:
    return sl.sha256(f"poc-h57-h:{lbl}".encode()).hex()


def bh(h: int) -> str:
    return h32(f"blk-{h}")


def main() -> int:
    tip_h, now = 750000, 1770000000
    tip_t = now - 60
    tip_mtp = tip_t - 300
    fk, ao, ag1, ag2, ex_loc, ex_for, dv = (kp(s) for s in ("f", "ao", "ag1", "ag2", "exl", "exf", "dv"))
    ftx = h32("ftx")
    ch = {
        "best_header_height": tip_h,
        "blocks": {bh(h): h for h in range(tip_h - 3000, tip_h + 1)},
        "block_times": {str(h): tip_mtp - (tip_h - h) * 600 for h in range(tip_h - 3000, tip_h + 1)},
        "clock_watermark": now - 100,
        "comparison_peers": [
            {"id": "p1", "height": tip_h, "hash_at_tip": bh(tip_h), "healthy": True},
            {"id": "p2", "height": tip_h, "hash_at_tip": bh(tip_h), "healthy": True},
        ],
        "credible_utc_interval": [now - 10, now + 10],
        "genesis": GENESIS, "in_ibd": False, "names": {}, "network": "main", "node_reachable": True,
        "now": now,
        "observation_bracket": {"consistent": True, "start": {"height": tip_h, "hash": bh(tip_h)}, "end": {"height": tip_h, "hash": bh(tip_h)}},
        "tip_first_sight": tip_t, "tip_hash": bh(tip_h), "tip_header_time": tip_t, "tip_height": tip_h,
        "tip_median_time_past": tip_mtp, "txindex": True,
        "txs": {ftx: {"block_hash": bh(tip_h - 2999), "block_time": tip_mtp - 2999 * 600, "confirmed_height": tip_h - 2999, "outputs": {"0": {"script_pubkey_hex": fk["p2wpkh_spk"], "value_sat": 1000000}}}},
    }

    def w_in(ptx=ftx, pv=0, ki=fk):
        return sv.make_segwit_input(ptx, pv, sighash=0x01, witness_extra=[ki["pk33"]], prevout_script_pubkey_hex=ki["p2wpkh_spk"])

    def add_tx(txid, h, outs, inputs=None, opr=None):
        o = copy.deepcopy(outs)
        if opr is not None and "0" not in o:
            o["0"] = {"script_pubkey_hex": opr, "value_sat": 0}
        ch["txs"][txid] = {"block_hash": bh(h), "block_time": ch["block_times"][str(h)], "confirmed_height": h, "inputs": inputs or [w_in()], "outputs": o}

    # Alice rotates link.grant from ag1 -> ag2 at height 749700 (after grant recent_block 749500) -> Step 7 NAME_ROLE_CHANGED closure!
    areg = {"txid": h32("areg"), "vout": 0}
    apin = {"name": "d/alice", "registration": areg, "owner_policy": ao["owner_pol"]}
    rec = sv.make_name_history(
        "d/alice", areg, ao["owner_pol"], {"link": {"grant": ag1["xonly"]}},
        first_height=748000, update_height=749000,
        extra_updates=[{"txid": h32("rot-u"), "confirmed_height": 749700, "value": {"link": {"grant": ag2["xonly"]}}}],
    )
    for u in rec["updates"]:
        if u.get("confirmed_height") is not None:
            u["block_hash"] = bh(u["confirmed_height"])
            u["block_time"] = ch["block_times"][str(u["confirmed_height"])]
    ch["names"]["d/alice"] = rec

    def mk_grant(exec_name, exec_k, lbl):
        stx, lk = h32(f"s-{lbl}"), kp(f"lk-{lbl}")
        add_tx(stx, 749400, {"0": {"script_pubkey_hex": ao["p2wpkh_spk"], "value_sat": 1000}, "1": {"script_pubkey_hex": lk["p2wpkh_spk"], "value_sat": 1000}})
        qm = [{"kind": "seallink/count", "resource": "mailbox:d/alice:primary", "unit": "messages", "window": "seconds:3600", "max": "5"}]
        gp = {
            "type": "seallink-grant/1", "network": "main", "genesis": GENESIS,
            "issuer": {**apin, "role_policy": {"m": 1, "pks": [ag1["xonly"]]}},
            "executor": {"name": exec_name, "key": exec_k["xonly"]},
            "recipient": {"mode": "key", "key": dv["xonly"]},
            "capabilities": [{"action": "mail/send", "target": "mailbox:d/alice:primary", "quotas": qm}],
            "revocation": {"mode": "seal", "kind": "revocable", "construction": "W", "seal": {"txid": stx, "vout": 0, "script_policy": ao["owner_pol"]}},
            "recent_block": bh(749500), "not_before_height": 749500, "not_after_height": 760000, "min_depth": 1,
        }
        g = sl.sign_envelope(gp, [ag1["sk"]])
        gid = sl.object_id(gp)
        itx = h32(f"itx-{lbl}")
        add_tx(itx, 749600, {}, inputs=[w_in(stx, 1, lk)], opr=sl.encode_opreturn(0x01, sl.signing_digest({"genesis": GENESIS, "grant_content_addr": sl.content_addr(g), "grant_id": gid, "type": "seallink-issuance/1"}).hex()).hex())
        return g, gid, itx

    def mk_j(lbl):
        jid = h32(lbl)
        ew = {"journal_id": jid, "network": "main", "genesis": GENESIS, "pos": 0, "commitment": None, "active_write_token": 1}
        j = sv.FencedJournal(journal_id=jid, chain_scope=("main", GENESIS), write_token=1, external_witness=ew, enabled_modules=sv.ALL_OPTIONAL_MODULES)
        ew["commitment"] = j.commitment
        return j, ew

    g_for, gid_for, itx_for = mk_grant("d/foreign-exec", ex_for, "for")
    g_loc, gid_loc, itx_loc = mk_grant("d/alice", ex_loc, "loc")
    v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=GENESIS, enabled_modules=sv.ALL_OPTIONAL_MODULES)
    ecfg = {"name": "d/alice", "key": ex_loc["xonly"], "self_hosted": True, "pin": apin}
    body = b"hi"

    # POSITIVE (Class II spec-divergence demo): Linear SPEC-06 §4 Step 7 before Step 9b writes
    # NAME_ROLE_CHANGED closure on a foreign-executor grant!
    j_linear, _ = mk_j("j-linear")
    # Simulate linear Step 7 writing closure before Step 9b checks grant.executor == local executor:
    j_linear.record_closure({"name": "d/alice", "policy_sha256": sl.sha256(sl.jcs_encode({"m": 1, "pks": [ag1["xonly"]]})).hex(), "registration": areg, "retired_before_height": 749700, "role": "grant", "subject_kind": "role"}, "NAME_ROLE_CHANGED", observed_at=now, observed_height=tip_h)
    assert j_linear.pos == 1, "Linear spec ordering mutates journal before Step 9b foreign-executor check"
    print("PASS [positive — literal linear spec]: SPEC-06 §4 Step 7 before Step 9b writes closure (pos=1) on foreign-executor grant")

    # NEGATIVE CONTROL A (tools/ defends Attack A via ReadOnlyJournalOverlay + _grant_targets_this_executor):
    inv_for = sl.sign_envelope({
        "type": "seallink-invocation/1", "network": "main", "genesis": GENESIS,
        "executor": {"name": "d/alice", "key": ex_loc["xonly"]}, "action": "mail/send", "target": "mailbox:d/alice:primary",
        "arguments": {"to": "bob@example.com", "subject": "hi", "body_sha256": sl.sha256(body).hex(), "size_bytes": str(len(body))},
        "proof_path": [{"grant_id": gid_for, "issuance_txid": itx_for}],
        "nonce": h32("inv-for"), "iat": now - 100, "exp": now + 900,
    }, [dv["sk"]])
    j_for, ew_for = mk_j("j-for")
    r_for = v.admit_and_reserve(inv_for, {"grants": [g_for]}, sv.ChainView(ch), j_for, ecfg, raw_body_bytes=body)
    assert r_for.verdict == "REFUSE" and j_for.pos == 0 and ew_for["pos"] == 0, f"Expected 0 writes on foreign grant, got {r_for} pos={j_for.pos}"

    # Local-executor Step 7 SHOULD persist closure (pos=1)!
    inv_loc = sl.sign_envelope({
        "type": "seallink-invocation/1", "network": "main", "genesis": GENESIS,
        "executor": {"name": "d/alice", "key": ex_loc["xonly"]}, "action": "mail/send", "target": "mailbox:d/alice:primary",
        "arguments": {"to": "bob@example.com", "subject": "hi", "body_sha256": sl.sha256(body).hex(), "size_bytes": str(len(body))},
        "proof_path": [{"grant_id": gid_loc, "issuance_txid": itx_loc}],
        "nonce": h32("inv-loc"), "iat": now - 100, "exp": now + 900,
    }, [dv["sk"]])
    j_loc, ew_loc = mk_j("j-loc")
    r_loc = v.admit_and_reserve(inv_loc, {"grants": [g_loc]}, sv.ChainView(ch), j_loc, ecfg, raw_body_bytes=body)
    assert r_loc.verdict == "REFUSE" and r_loc.refusal_code == "NAME_ROLE_CHANGED" and j_loc.pos == 1, f"Expected local Step 7 closure pos=1, got {r_loc} pos={j_loc.pos}"
    print(f"PASS [negative control A — tools/ defends]: foreign-executor grant -> {r_for.refusal_code} with pos={j_for.pos} (vs local grant -> {r_loc.refusal_code} pos={j_loc.pos})")

    # NEGATIVE CONTROL B (tools/ defends Attack B: verify_migration valid Proofs (a)-(c) + invalid dest_accept_stmt -> 0 writes):
    so, sg, srk, do, dg, drk, ho, hg = (kp(s) for s in ("so", "sg", "srk", "do", "dg", "drk", "ho", "hg"))
    sreg, dreg, hreg = {"txid": h32("sreg"), "vout": 0}, {"txid": h32("dreg"), "vout": 0}, {"txid": h32("hreg"), "vout": 0}
    spin, dpin, hpin = {"name": "d/src", "registration": sreg, "owner_policy": so["owner_pol"]}, {"name": "d/dst", "registration": dreg, "owner_policy": do["owner_pol"]}, {"name": "d/hol", "registration": hreg, "owner_policy": ho["owner_pol"]}
    sman = {"type": "seallink-manifest/1", "network": "main", "owner": "d/src", "seq": 1, "service": {"actions": ["mail/send"], "endpoint": "https://s.ex", "receipt_key": srk["xonly"], "service_type": "mail", "tls_spki_sha256": h32("ss")}}
    dman = {"type": "seallink-manifest/1", "network": "main", "owner": "d/dst", "seq": 1, "service": {"actions": ["mail/send"], "endpoint": "https://d.ex", "receipt_key": drk["xonly"], "service_type": "mail", "tls_spki_sha256": h32("sd")}}
    hman = {"type": "seallink-manifest/1", "network": "main", "owner": "d/hol", "seq": 1, "providers": [{"label": "primary", "provider": dpin, "service_type": "mail"}]}
    for nm, rg_op, ok, gk, mn in (("d/src", sreg, so, sg, sman), ("d/dst", dreg, do, dg, dman), ("d/hol", hreg, ho, hg, hman)):
        rc = sv.make_name_history(nm, rg_op, ok["owner_pol"], {"link": {"grant": gk["xonly"]}, "m": {"h": sl.content_addr(mn), "s": 1}}, first_height=748000, update_height=749000)
        for u in rc["updates"]:
            if u.get("confirmed_height") is not None:
                u["block_hash"] = bh(u["confirmed_height"])
                u["block_time"] = ch["block_times"][str(u["confirmed_height"])]
        ch["names"][nm] = rc
    mid = h32("mid")
    inv_obj = {"migration_id": mid, "holder_name": "d/hol", "service_type": "mail", "label": "primary", "items": []}
    inv_sha = sl.content_addr(inv_obj)
    mp = {"type": "seallink-migration/1", "network": "main", "genesis": GENESIS, "migration_id": mid, "holder": hpin, "service_type": "mail", "label": "primary", "source_executor": spin, "dest_executor": dpin, "journal_pos": 1, "journal_commitment": h32("jc"), "inventory_sha256": inv_sha, "outstanding_exposure": [], "issued_at": 1769999000}
    fsp = {"type": "seallink-statement/1", "network": "main", "genesis": GENESIS, "issuer": spin, "statement_kind": "migration-fence", "seq": 1, "not_before": 1769990000, "not_after": 1770100000, "subject": {"dest_executor": dpin, "holder": hpin, "inventory_sha256": inv_sha, "migration_id": mid, "predecessor_grant_seals": [], "source_journal_commitment": h32("jc"), "source_journal_pos": 1}}
    bad_dstmt = sl.sign_envelope({"type": "seallink-statement/1", "network": "main", "genesis": GENESIS, "issuer": dpin, "statement_kind": "migration-accept", "seq": 1, "not_before": 1769990000, "not_after": 1770100000, "subject": {"fencing_statement_id": sl.object_id(fsp), "holder": hpin, "inventory_sha256": inv_sha, "migration_id": mid, "source_executor": spin}}, [srk["sk"]])
    eb = {
        "inventory": inv_obj, "source_journal_pos": 1, "source_journal_commitment": h32("jc"),
        "fencing_statement": sl.sign_envelope(fsp, [srk["sk"]]),
        "holder_assent": sl.sign_envelope({"type": "seallink-assent/1", "network": "main", "genesis": GENESIS, "target_type": "seallink-migration/1", "target_id": sl.object_id(mp), "party_id": "holder", "party_role": "holder", "party_name": "d/hol", "issued_at": 1769999000, "expires_at": 1770100000, "nonce": h32("ha")}, [hg["sk"]]),
        "dest_accept_stmt": bad_dstmt,
    }
    j_mig, ew_mig = mk_j("j-mig")
    r_mig = v.verify_migration(sl.sign_envelope(mp, [srk["sk"]]), eb, j_mig, sv.ChainView(ch), {"d/src": sman, "d/dst": dman, "d/hol": hman}, mode="activate", local_executor_pin=dpin)
    assert r_mig.verdict == "REFUSE" and r_mig.refusal_code == "SERVICE_MIGRATION_INVALID" and j_mig.pos == 0 and ew_mig["pos"] == 0
    print(f"PASS [negative control B — tools/ defends]: verify_migration w/ invalid dest_accept_stmt -> {r_mig.refusal_code} with pos={j_mig.pos}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
