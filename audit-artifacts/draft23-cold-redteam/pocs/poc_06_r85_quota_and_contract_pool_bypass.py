#!/usr/bin/env python3
"""
PoC F-06 (H5-08): Depth-2 R8.5 Window-Mismatch & Contract-Pool Bypass,
Child-Introduced Quota Contradiction, R8.6 uint32 Overflow, and Class II Controls.

Demonstrates against unmodified tools/seallink_verifier.py + tools/seallink_ref.py:
  (a) R8.5 window-mismatch bypass (Class I HIGH):
      Root grant caps mail/send at window="term", max="2", while delegate.pools
      and template use window="blocks:100", max="4" (2 rows x 2). Both
      check_whole_parent_budget_r85 (seallink_ref.py:3368-3370) and depth-1
      deduction (seallink_verifier.py:15636-15644) only compare matching 4-tuples
      (kind, resource, unit, window) -> 6 calls ADMIT under a root max=2 grant!
      Negative controls: same-window pool=4 > root=2 -> REFUSE GRANT_CHILD_WIDER;
      same-window pool=2 == root=2 -> root cap_eff=0 -> REFUSE QUOTA_EXCEEDED.
  (b) Contract machine_terms max=2 bypass (Class I HIGH):
      Contract machine_terms hard-caps mail/send at window="term", max="2".
      Root places ONLY mail/read in root.capabilities and puts mail/send term:4
      in delegate.pools (2 rows x 2, scaling to 2048 rows x 2 = 4,096 calls).
      Neither _verify_contract_disclosed_clauses nor check_whole_parent_budget_r85
      bounds delegate.pools against contract.machine_terms -> 4 calls ADMIT!
      Negative control: root directly putting mail/send term:4 under the same
      max=2 contract is refused.
  (c) Child-introduced new quota contradiction (Class I MEDIUM):
      Child grant introduces a brand-new quota key (blocks:50, max=1) absent
      from parent/template -> ADMIT (contradicting SPEC-06:69,113), vs negative
      control widening an existing template quota -> REFUSE GRANT_CHILD_WIDER.
  (d) R8.6 seal.vout = 0xFFFFFFFF overflow (Class I LOW):
      check_disjoint_ranges_r86 (seallink_ref.py:3396) computes seal.vout + 1 = 2^32
      with no uint32 upper-bound check -> returns True, whereas stop_first=0xFFFFFFFF,
      count=2 is defended at L3410 -> returns False.
  (e) Class II control (MEDIUM):
      Child adding contract_id when parent omits it is defended at
      seallink_verifier.py:16541 -> REFUSE GRANT_CHILD_WIDER.
"""

from __future__ import annotations

import copy
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT / "tools"))

import seallink_ref as sl
import seallink_verifier as sv

assert sv.jsonschema_available(), "Draft 2020-12 jsonschema required"


def main() -> None:
    v = sv.Tier1Verifier(require_jsonschema=True)
    gen = v.pinned_genesis
    tip_h = 750000
    now = 1770000000

    def kp(seed: str) -> dict:
        sk = sl.deterministic_privkey(f"poc06:{seed}")
        pk33 = sl.compressed_pubkey(sk)
        return {
            "sk": sk,
            "pk33": pk33,
            "xonly": sl.xonly_pubkey(sk),
            "spk": sl.compile_script_policy({"kind": "key", "pk": pk33})[0].hex(),
            "owner_pol": {"kind": "key", "pk": pk33},
        }

    def h32(label: str) -> str:
        return sl.sha256(f"poc06:{label}".encode()).hex()

    def bh(h: int) -> str:
        return h32(f"blk-{h}")

    def mk_chain() -> dict:
        blks = {bh(h): h for h in range(tip_h - 3000, tip_h + 1)}
        btimes = {str(h): now - (tip_h - h) * 600 for h in range(tip_h - 3000, tip_h + 1)}
        fk = kp("funder")
        ftx = h32("fund")
        return {
            "network": "main",
            "genesis": gen,
            "tip_height": tip_h,
            "tip_hash": bh(tip_h),
            "tip_header_time": now - 60,
            "tip_first_sight": now - 30,
            "now": now,
            "clock_watermark": now - 100,
            "tip_median_time_past": now - 300,
            "credible_utc_interval": [now - 10, now + 10],
            "best_header_height": tip_h,
            "in_ibd": False,
            "txindex": True,
            "node_reachable": True,
            "observation_bracket": {
                "consistent": True,
                "start": {"height": tip_h, "hash": bh(tip_h)},
                "end": {"height": tip_h, "hash": bh(tip_h)},
            },
            "comparison_peers": [{"id": "p1", "height": tip_h, "hash_at_tip": bh(tip_h), "healthy": True}],
            "blocks": blks,
            "block_times": btimes,
            "names": {},
            "txs": {
                ftx: {
                    "block_hash": bh(tip_h - 2500),
                    "block_time": btimes[str(tip_h - 2500)],
                    "confirmed_height": tip_h - 2500,
                    "outputs": {"0": {"script_pubkey_hex": fk["spk"], "value_sat": 1000000}},
                }
            },
            "_ftx": ftx,
            "_fk": fk,
        }

    def winp(ch: dict, ptx: str | None = None, pv: int = 0, ki: dict | None = None) -> dict:
        ki = ki or ch["_fk"]
        return sv.make_segwit_input(
            ptx or ch["_ftx"],
            pv,
            witness_extra=[ki["pk33"]],
            prevout_script_pubkey_hex=ki["spk"],
        )

    def add_tx(ch: dict, txid: str, h: int, outputs: dict, inputs: list | None = None, opret: str | None = None) -> None:
        outs = copy.deepcopy(outputs)
        if opret is not None and "0" not in outs:
            outs["0"] = {"script_pubkey_hex": opret, "value_sat": 0}
        ch["txs"][txid] = {
            "block_hash": bh(h),
            "block_time": ch["block_times"][str(h)],
            "confirmed_height": h,
            "inputs": inputs if inputs is not None else [winp(ch)],
            "outputs": outs,
        }

    def add_name(ch: dict, name: str, reg: dict, owner_pol: dict, val_obj: dict, first_h: int = 748000, upd_h: int = 749000) -> dict:
        rec = sv.make_name_history(name, reg, owner_pol, val_obj, first_height=first_h, update_height=upd_h)
        for u in rec["updates"]:
            uh = u.get("confirmed_height")
            if uh is not None:
                u["block_hash"] = bh(uh)
                u["block_time"] = ch["block_times"][str(uh)]
        ch["names"][name] = rec
        return rec

    def clean_ch(ch: dict) -> sv.ChainView:
        return sv.ChainView({k: val for k, val in ch.items() if not k.startswith("_")})

    def anchor_grant(ch: dict, g_env: dict, txid: str, h: int, extra_inps: list | None = None) -> str:
        gp = g_env["payload"]
        gid = sl.object_id(gp)
        prep = {
            "genesis": gp["genesis"],
            "grant_content_addr": sl.content_addr(g_env),
            "grant_id": gid,
            "type": "seallink-issuance/1",
        }
        if "contract_id" in gp:
            prep["contract_id"] = gp["contract_id"]
        dig = sl.signing_digest(prep).hex()
        opret = sl.encode_opreturn(0x01, dig, 0x00).hex()
        add_tx(ch, txid, h, {}, inputs=(extra_inps if extra_inps is not None else [winp(ch)]), opret=opret)
        return gid

    ch = mk_chain()
    k_iss_own = kp("iss-own")
    k_iss_gr = kp("iss-gr")
    k_del = kp("del")
    k_rcpt = kp("rcpt")
    k_ex_rec = kp("ex-rec")
    k_seal = kp("seal")
    k_cseal = kp("cseal")
    k_row = kp("row")

    reg_iss = {"txid": h32("reg-iss"), "vout": 0}
    add_name(ch, "id/alice", reg_iss, k_iss_own["owner_pol"], {"link": {"grant": k_iss_gr["xonly"]}})
    exec_pin = {"name": "id/alice", "registration": reg_iss, "owner_policy": k_iss_own["owner_pol"]}
    exec_cfg = {"name": "id/alice", "pin": exec_pin, "self_hosted": True, "key": k_ex_rec["xonly"]}
    iss_pin = {
        "name": "id/alice",
        "registration": reg_iss,
        "owner_policy": k_iss_own["owner_pol"],
        "role_policy": {"m": 1, "pks": [k_iss_gr["xonly"]]},
    }
    target_mb = "mailbox:id/alice:main"
    tpl_exec = {"name": "id/alice", "key": k_ex_rec["xonly"]}

    # Contract with machine_terms capping mail/send at window="term", max="2"
    c_salt = h32("csalt")
    cl_salt = h32("cl-salt-0")
    c_mterms = {
        "capabilities": [
            {
                "action": "mail/send",
                "target": target_mb,
                "where": {},
                "quotas": [
                    {
                        "kind": "seallink/count",
                        "resource": target_mb,
                        "unit": "messages",
                        "window": "term",
                        "max": "2",
                    }
                ],
            },
            {"action": "mail/read", "target": target_mb, "where": {}},
        ],
        "not_before_height": tip_h - 100,
        "not_after_height": tip_h + 500,
    }
    c_clause = {"title": "MailSendLimit", "text": "At most 2 messages.", "machine_terms": c_mterms}
    c_comm = sl.clause_commit(cl_salt, c_clause)
    c_seal_tx = h32("c-seal")
    add_tx(ch, c_seal_tx, tip_h - 150, {"0": {"script_pubkey_hex": k_seal["spk"], "value_sat": 1000}})
    c_obj = {
        "type": "seallink-contract/1",
        "network": "main",
        "genesis": gen,
        "profile": "mail-v1",
        "contract_salt": c_salt,
        "parties": [
            {
                "party_id": "owner",
                "role": "issuer",
                "name_pin": exec_pin,
                "signing_policy": {"m": 1, "pks": [k_iss_gr["xonly"]]},
            },
            {
                "party_id": "agent",
                "role": "recipient",
                "signing_policy": {"m": 1, "pks": [k_rcpt["xonly"]]},
            },
        ],
        "window": {"not_before_height": tip_h - 100, "not_after_height": tip_h + 500},
        "clause_commitments": [c_comm],
        "machine_clause_indices": [0],
        "seal": {"txid": c_seal_tx, "vout": 0, "script_policy": k_seal["owner_pol"]},
    }
    cid = sl.object_id(c_obj)
    c_anc_tx = h32("c-anc")
    add_tx(ch, c_anc_tx, tip_h - 90, {}, opret=sl.encode_opreturn(0x07, cid, 0x00).hex())

    ass1_p = {
        "type": "seallink-assent/1",
        "network": "main",
        "genesis": gen,
        "target_type": "seallink-contract/1",
        "target_id": cid,
        "party_id": "owner",
        "party_name": "id/alice",
        "party_role": "issuer",
        "issued_at": ch["block_times"][str(tip_h - 95)] - 60,
        "expires_at": now + 86400,
        "nonce": h32("a1"),
    }
    ass1 = sl.sign_envelope(ass1_p, [k_iss_gr["sk"]])
    a1_tx = h32("a1-tx")
    add_tx(ch, a1_tx, tip_h - 95, {}, opret=sl.encode_opreturn(0x01, sl.content_addr(ass1), 0x00).hex())

    ass2_p = {
        "type": "seallink-assent/1",
        "network": "main",
        "genesis": gen,
        "target_type": "seallink-contract/1",
        "target_id": cid,
        "party_id": "agent",
        "party_role": "recipient",
        "issued_at": ch["block_times"][str(tip_h - 95)] - 60,
        "expires_at": now + 86400,
        "nonce": h32("a2"),
    }
    ass2 = sl.sign_envelope(ass2_p, [k_rcpt["sk"]])
    a2_tx = h32("a2-tx")
    add_tx(ch, a2_tx, tip_h - 95, {}, opret=sl.encode_opreturn(0x01, sl.content_addr(ass2), 0x00).hex())

    # Grant seals & row UTXOs
    r_seal_tx = h32("r-seal")
    add_tx(
        ch,
        r_seal_tx,
        tip_h - 120,
        {
            "0": {"script_pubkey_hex": k_seal["spk"], "value_sat": 1000},
            "1": {"script_pubkey_hex": k_seal["spk"], "value_sat": 1000},
        },
    )
    c_seal_pol = {"kind": "key", "pk": k_cseal["pk33"]}
    c1_seal_tx = h32("c1-seal")
    add_tx(
        ch,
        c1_seal_tx,
        tip_h - 120,
        {
            "0": {"script_pubkey_hex": k_cseal["spk"], "value_sat": 1000},
            "1": {"script_pubkey_hex": k_cseal["spk"], "value_sat": 1000},
        },
    )
    c2_seal_tx = h32("c2-seal")
    add_tx(
        ch,
        c2_seal_tx,
        tip_h - 120,
        {
            "0": {"script_pubkey_hex": k_cseal["spk"], "value_sat": 1000},
            "1": {"script_pubkey_hex": k_cseal["spk"], "value_sat": 1000},
        },
    )
    row_tx = h32("row-tx")
    add_tx(
        ch,
        row_tx,
        tip_h - 120,
        {
            "0": {"script_pubkey_hex": k_row["spk"], "value_sat": 1000},
            "1": {"script_pubkey_hex": k_row["spk"], "value_sat": 1000},
        },
    )

    body_bytes = b"hello"
    body_sha = sl.sha256(body_bytes).hex()

    def build_scenario(
        root_caps: list,
        pool_list: list,
        tpl_caps: list,
        child_caps: list,
        include_root_contract: bool = False,
        child_add_contract: bool = False,
        tag: str = "x",
    ):
        ch_x = copy.deepcopy(ch)
        rgp = {
            "type": "seallink-grant/1",
            "network": "main",
            "genesis": gen,
            "issuer": iss_pin,
            "recipient": {"mode": "key", "key": k_rcpt["xonly"]},
            "executor": tpl_exec,
            "recent_block": bh(tip_h - 60),
            "not_before_height": tip_h - 50,
            "not_after_height": tip_h + 400,
            "min_depth": 1,
            "revocation": {
                "mode": "seal",
                "construction": "W",
                "kind": "revocable",
                "seal": {"txid": r_seal_tx, "vout": 0, "script_policy": k_seal["owner_pol"]},
            },
            "capabilities": root_caps,
            "delegate": {
                "key": k_del["xonly"],
                "child_seal_key": k_cseal["pk33"],
                "pools": pool_list,
                "groups": [
                    {
                        "ranges": [{"txid": row_tx, "first": 0, "count": 2, "script_policy": k_row["owner_pol"]}],
                        "template": {
                            "executor": tpl_exec,
                            "notary_mode": "none",
                            "recipient_rule": {"mode": "exact_key", "key": k_rcpt["xonly"]},
                            "capabilities": tpl_caps,
                        },
                    }
                ],
            },
        }
        if include_root_contract:
            rgp["contract_id"] = cid
        rg = sl.sign_envelope(rgp, [k_iss_gr["sk"]])
        ritx = h32(f"r-itx-{tag}")
        rgid = anchor_grant(ch_x, rg, ritx, tip_h - 40, extra_inps=[winp(ch_x, r_seal_tx, 1, k_seal)])

        children = []
        for ord_idx, c_stx in [(1, c1_seal_tx), (2, c2_seal_tx)]:
            cgp = {
                "type": "seallink-grant/1",
                "network": "main",
                "genesis": gen,
                "recipient": {"mode": "key", "key": k_rcpt["xonly"]},
                "executor": tpl_exec,
                "parent": {"grant_id": rgid, "ordinal": ord_idx},
                "recent_block": bh(tip_h - 35),
                "not_before_height": tip_h - 30,
                "not_after_height": tip_h + 300,
                "min_depth": 1,
                "revocation": {
                    "mode": "seal",
                    "construction": "W",
                    "kind": "revocable",
                    "seal": {"txid": c_stx, "vout": 0, "script_policy": c_seal_pol},
                },
                "capabilities": child_caps,
            }
            if include_root_contract or child_add_contract:
                cgp["contract_id"] = cid
            cg = sl.sign_envelope(cgp, [k_del["sk"]])
            citx = h32(f"c{ord_idx}-itx-{tag}")
            cgid = anchor_grant(
                ch_x,
                cg,
                citx,
                tip_h - 25,
                extra_inps=[winp(ch_x, c_stx, 1, k_cseal), winp(ch_x, row_tx, ord_idx - 1, k_row)],
            )
            children.append((cg, cgid, citx))

        bnd = {
            "grants": [rg] + [c[0] for c in children],
            "contract": c_obj,
            "contract_anchor_txid": c_anc_tx,
            "contract_assents": [ass1, ass2],
            "assent_anchors": {"owner": a1_tx, "agent": a2_tx},
            "disclosed_clauses": {"0": {"salt_hex": cl_salt, "clause": c_clause}},
        }
        return ch_x, bnd, rgid, ritx, children

    def run_inv(ch_x: dict, bnd: dict, j: sv.FencedJournal, ppath: list, nonce_lbl: str) -> sv.VerifierResult:
        ip = {
            "type": "seallink-invocation/1",
            "network": "main",
            "genesis": gen,
            "executor": tpl_exec,
            "proof_path": ppath,
            "action": "mail/send",
            "target": target_mb,
            "arguments": {
                "to": "bob@example.com",
                "subject": "hi",
                "body_sha256": body_sha,
                "size_bytes": str(len(body_bytes)),
            },
            "iat": now - 5,
            "exp": now + 300,
            "nonce": h32(nonce_lbl),
        }
        return v.admit_and_reserve(
            sl.sign_envelope(ip, [k_rcpt["sk"]]),
            bnd,
            clean_ch(ch_x),
            j,
            exec_cfg,
            raw_body_bytes=body_bytes,
        )

    root_cap_term2 = {
        "action": "mail/send",
        "target": target_mb,
        "where": {},
        "quotas": [{"kind": "seallink/count", "resource": target_mb, "unit": "messages", "window": "term", "max": "2"}],
    }
    root_cap_term4 = {
        "action": "mail/send",
        "target": target_mb,
        "where": {},
        "quotas": [{"kind": "seallink/count", "resource": target_mb, "unit": "messages", "window": "term", "max": "4"}],
    }
    tpl_cap_term1 = {
        "action": "mail/send",
        "target": target_mb,
        "where": {},
        "quotas": [{"kind": "seallink/count", "resource": target_mb, "unit": "messages", "window": "term", "max": "1"}],
    }
    tpl_cap_blk2 = {
        "action": "mail/send",
        "target": target_mb,
        "where": {},
        "quotas": [{"kind": "seallink/count", "resource": target_mb, "unit": "messages", "window": "blocks:100", "max": "2"}],
    }
    read_cap = {"action": "mail/read", "target": target_mb, "where": {}}

    # -------------------------------------------------------------------------
    # (a) R8.5 window-mismatch bypass: root term:2 + pool blocks:100:4 (2 rows x 2) -> 6 ADMIT
    # -------------------------------------------------------------------------
    ch1, bnd1, rgid1, ritx1, [(_, c1id1, c1tx1), (_, c2id1, c2tx1)] = build_scenario(
        [root_cap_term2],
        [{"kind": "seallink/count", "resource": target_mb, "unit": "messages", "window": "blocks:100", "max": "4"}],
        [tpl_cap_blk2],
        [tpl_cap_blk2],
        include_root_contract=False,
        tag="a-win",
    )
    j1 = sv.FencedJournal(h32("j-a-win"), chain_scope=("main", gen))
    pp_r1 = [{"grant_id": rgid1, "issuance_txid": ritx1}]
    pp_c1 = [{"grant_id": rgid1, "issuance_txid": ritx1}, {"grant_id": c1id1, "issuance_txid": c1tx1}]
    pp_c2 = [{"grant_id": rgid1, "issuance_txid": ritx1}, {"grant_id": c2id1, "issuance_txid": c2tx1}]
    res_a = [
        (lbl, r.verdict, r.refusal_code)
        for lbl, pp in [
            ("root-1", pp_r1),
            ("root-2", pp_r1),
            ("root-3-over", pp_r1),
            ("c1-1", pp_c1),
            ("c1-2", pp_c1),
            ("c1-3-over", pp_c1),
            ("c2-1", pp_c2),
            ("c2-2", pp_c2),
            ("c2-3-over", pp_c2),
        ]
        for r in [run_inv(ch1, bnd1, j1, pp, f"a-{lbl}")]
    ]
    admitted_a = [lbl for lbl, vd, _ in res_a if vd == "ADMIT"]
    print(f"[a] R8.5 window-mismatch bypass (root term:2, pool blocks:100:4): admitted={len(admitted_a)} {res_a}")
    assert admitted_a == ["root-1", "root-2", "c1-1", "c1-2", "c2-1", "c2-2"], f"Expected 6 ADMIT, got {res_a}"
    assert [rc for lbl, vd, rc in res_a if lbl.endswith("-over")] == ["QUOTA_EXCEEDED"] * 3

    # (a) Negative control 1: same-window pool=4 > root=2 -> REFUSE GRANT_CHILD_WIDER
    ch_nc1, bnd_nc1, rgid_nc1, ritx_nc1, [(_, c1id_nc1, c1tx_nc1), _] = build_scenario(
        [root_cap_term2],
        [{"kind": "seallink/count", "resource": target_mb, "unit": "messages", "window": "term", "max": "4"}],
        [root_cap_term2],
        [root_cap_term2],
        include_root_contract=False,
        tag="a-nc1",
    )
    j_nc1 = sv.FencedJournal(h32("j-a-nc1"), chain_scope=("main", gen))
    r_nc1 = run_inv(ch_nc1, bnd_nc1, j_nc1, [{"grant_id": rgid_nc1, "issuance_txid": ritx_nc1}, {"grant_id": c1id_nc1, "issuance_txid": c1tx_nc1}], "a-nc1-1")
    print(f"[a-neg1] Same-window pool=4 > root=2: {r_nc1.verdict} {r_nc1.refusal_code}")
    assert r_nc1.verdict == "REFUSE" and r_nc1.refusal_code == "GRANT_CHILD_WIDER"

    # (a) Negative control 2: same-window pool=2 == root=2 -> root cap_eff=0 -> REFUSE QUOTA_EXCEEDED
    ch_nc2, bnd_nc2, rgid_nc2, ritx_nc2, _ = build_scenario(
        [root_cap_term2],
        [{"kind": "seallink/count", "resource": target_mb, "unit": "messages", "window": "term", "max": "2"}],
        [tpl_cap_term1],
        [tpl_cap_term1],
        include_root_contract=False,
        tag="a-nc2",
    )
    j_nc2 = sv.FencedJournal(h32("j-a-nc2"), chain_scope=("main", gen))
    r_nc2 = run_inv(ch_nc2, bnd_nc2, j_nc2, [{"grant_id": rgid_nc2, "issuance_txid": ritx_nc2}], "a-nc2-1")
    print(f"[a-neg2] Same-window pool=2 == root=2 (cap_eff=0): {r_nc2.verdict} {r_nc2.refusal_code}")
    assert r_nc2.verdict == "REFUSE" and r_nc2.refusal_code == "QUOTA_EXCEEDED"

    # -------------------------------------------------------------------------
    # (b) Contract machine_terms max=2 bypass via root=[mail/read] + pool=[mail/send term:4] -> 4 ADMIT
    # -------------------------------------------------------------------------
    ch2, bnd2, rgid2, ritx2, [(_, c1id2, c1tx2), (_, c2id2, c2tx2)] = build_scenario(
        [read_cap],
        [{"kind": "seallink/count", "resource": target_mb, "unit": "messages", "window": "term", "max": "4"}],
        [root_cap_term2],
        [root_cap_term2],
        include_root_contract=True,
        tag="b-contract",
    )
    j2 = sv.FencedJournal(h32("j-b-contract"), chain_scope=("main", gen))
    pp2_c1 = [{"grant_id": rgid2, "issuance_txid": ritx2}, {"grant_id": c1id2, "issuance_txid": c1tx2}]
    pp2_c2 = [{"grant_id": rgid2, "issuance_txid": ritx2}, {"grant_id": c2id2, "issuance_txid": c2tx2}]
    res_b = [
        (lbl, r.verdict, r.refusal_code)
        for lbl, pp in [
            ("c1-1", pp2_c1),
            ("c1-2", pp2_c1),
            ("c1-3-over", pp2_c1),
            ("c2-1", pp2_c2),
            ("c2-2", pp2_c2),
            ("c2-3-over", pp2_c2),
        ]
        for r in [run_inv(ch2, bnd2, j2, pp, f"b-{lbl}")]
    ]
    admitted_b = [lbl for lbl, vd, _ in res_b if vd == "ADMIT"]
    print(f"[b] Contract machine_terms max=2 bypass (2 rows x 2, scales to 4,096): admitted={len(admitted_b)} {res_b}")
    assert admitted_b == ["c1-1", "c1-2", "c2-1", "c2-2"], f"Expected 4 ADMIT, got {res_b}"
    assert [rc for lbl, vd, rc in res_b if lbl.endswith("-over")] == ["QUOTA_EXCEEDED"] * 2

    # (b) Negative control: root directly claiming mail/send term:4 under the max=2 contract is refused
    ch_b_neg, bnd_b_neg, rgid_b_neg, ritx_b_neg, _ = build_scenario(
        [root_cap_term4],
        [{"kind": "seallink/count", "resource": target_mb, "unit": "messages", "window": "term", "max": "2"}],
        [tpl_cap_term1],
        [tpl_cap_term1],
        include_root_contract=True,
        tag="b-neg",
    )
    j_b_neg = sv.FencedJournal(h32("j-b-neg"), chain_scope=("main", gen))
    r_b_neg = run_inv(ch_b_neg, bnd_b_neg, j_b_neg, [{"grant_id": rgid_b_neg, "issuance_txid": ritx_b_neg}], "b-neg-1")
    print(f"[b-neg] Direct root mail/send term:4 under max=2 contract: {r_b_neg.verdict} {r_b_neg.refusal_code}")
    assert r_b_neg.verdict == "REFUSE" and r_b_neg.refusal_code == "CONTRACT_TERMS_MISMATCH"

    # -------------------------------------------------------------------------
    # (c) Child-introduced new quota blocks:50 returns ADMIT (contradicting SPEC-06:69,113)
    # -------------------------------------------------------------------------
    child_extra_q = {
        "action": "mail/send",
        "target": target_mb,
        "where": {},
        "quotas": [
            {"kind": "seallink/count", "resource": target_mb, "unit": "messages", "window": "term", "max": "1"},
            {"kind": "seallink/count", "resource": target_mb, "unit": "messages", "window": "blocks:50", "max": "1"},
        ],
    }
    ch3, bnd3, rgid3, ritx3, [(_, c1id3, c1tx3), _] = build_scenario(
        [root_cap_term2],
        [{"kind": "seallink/count", "resource": target_mb, "unit": "messages", "window": "term", "max": "2"}],
        [tpl_cap_term1],
        [child_extra_q],
        include_root_contract=False,
        tag="c-extraq",
    )
    j3 = sv.FencedJournal(h32("j-c-extraq"), chain_scope=("main", gen))
    r3 = run_inv(ch3, bnd3, j3, [{"grant_id": rgid3, "issuance_txid": ritx3}, {"grant_id": c1id3, "issuance_txid": c1tx3}], "c-extraq-1")
    print(f"[c] Child-introduced new quota blocks:50 (contradicts SPEC-06:69,113): {r3.verdict} {r3.refusal_code}")
    assert r3.verdict == "ADMIT" and r3.refusal_code is None

    # (c) Negative control: child widening existing template quota term:2 > tpl term:1 -> GRANT_CHILD_WIDER
    ch3_neg, bnd3_neg, rgid3_neg, ritx3_neg, [(_, c1id3_n, c1tx3_n), _] = build_scenario(
        [root_cap_term2],
        [{"kind": "seallink/count", "resource": target_mb, "unit": "messages", "window": "term", "max": "2"}],
        [tpl_cap_term1],
        [root_cap_term2],
        include_root_contract=False,
        tag="c-neg",
    )
    j3_neg = sv.FencedJournal(h32("j-c-neg"), chain_scope=("main", gen))
    r3_neg = run_inv(ch3_neg, bnd3_neg, j3_neg, [{"grant_id": rgid3_neg, "issuance_txid": ritx3_neg}, {"grant_id": c1id3_n, "issuance_txid": c1tx3_n}], "c-neg-1")
    print(f"[c-neg] Child widens existing template quota term:2 > term:1: {r3_neg.verdict} {r3_neg.refusal_code}")
    assert r3_neg.verdict == "REFUSE" and r3_neg.refusal_code == "GRANT_CHILD_WIDER"

    # -------------------------------------------------------------------------
    # (d) R8.6 seal.vout = 0xFFFFFFFF uint32 overflow -> True vs stop_first=0xFFFFFFFF, count=2 -> False
    # -------------------------------------------------------------------------
    parent_seal_overflow = {
        "revocation": {"mode": "seal", "seal": {"txid": h32("ovf-seal"), "vout": 0xFFFFFFFF}},
        "delegate": {
            "groups": [
                {"ranges": [{"txid": h32("ovf-row"), "first": 0, "count": 2}]}
            ]
        },
    }
    r86_seal_ovf = sl.check_disjoint_ranges_r86(parent_seal_overflow)
    print(f"[d] R8.6 seal.vout=0xFFFFFFFF (linkage vout=2^32 overflow): {r86_seal_ovf}")
    assert r86_seal_ovf is True

    parent_stop_overflow = {
        "revocation": {"mode": "seal", "seal": {"txid": h32("ok-seal"), "vout": 0}},
        "delegate": {
            "groups": [
                {
                    "ranges": [
                        {
                            "txid": h32("ok-row"),
                            "first": 0,
                            "count": 2,
                            "stop_txid": h32("ovf-stop"),
                            "stop_first": 0xFFFFFFFF,
                        }
                    ]
                }
            ]
        },
    }
    r86_stop_ovf = sl.check_disjoint_ranges_r86(parent_stop_overflow)
    print(f"[d-neg1] R8.6 stop_first=0xFFFFFFFF, count=2 (defended at L3410): {r86_stop_ovf}")
    assert r86_stop_ovf is False

    parent_linkage_collide = {
        "revocation": {"mode": "seal", "seal": {"txid": h32("col-tx"), "vout": 0}},
        "delegate": {
            "groups": [
                {"ranges": [{"txid": h32("col-tx"), "first": 1, "count": 1}]}
            ]
        },
    }
    r86_collide = sl.check_disjoint_ranges_r86(parent_linkage_collide)
    print(f"[d-neg2] R8.6 row colliding with seal.vout+1 linkage output: {r86_collide}")
    assert r86_collide is False

    # -------------------------------------------------------------------------
    # (e) Class II defense: child adding contract_id when parent omits it -> REFUSE GRANT_CHILD_WIDER
    # -------------------------------------------------------------------------
    ch_e, bnd_e, rgid_e, ritx_e, [(_, c1id_e, c1tx_e), _] = build_scenario(
        [root_cap_term2],
        [{"kind": "seallink/count", "resource": target_mb, "unit": "messages", "window": "term", "max": "2"}],
        [tpl_cap_term1],
        [tpl_cap_term1],
        include_root_contract=False,
        child_add_contract=True,
        tag="e-cls2",
    )
    j_e = sv.FencedJournal(h32("j-e-cls2"), chain_scope=("main", gen))
    r_e = run_inv(ch_e, bnd_e, j_e, [{"grant_id": rgid_e, "issuance_txid": ritx_e}, {"grant_id": c1id_e, "issuance_txid": c1tx_e}], "e-cls2-1")
    print(f"[e] Class II child adding contract_id when parent omits it: {r_e.verdict} {r_e.refusal_code}")
    assert r_e.verdict == "REFUSE" and r_e.refusal_code == "GRANT_CHILD_WIDER"

    print("PASS: poc_06_r85_quota_and_contract_pool_bypass")


if __name__ == "__main__":
    main()
